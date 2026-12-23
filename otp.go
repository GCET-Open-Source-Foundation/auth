package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/mail"
	"strings"
	"time"
)

/* Helper: Generates a secure random number based on the configured OTP length */
func (a *Auth) generateOTP() (string, error) {
	/* 1. Validation Guard */
	if a.otpLength < 4 || a.otpLength > 10 {
		return "", fmt.Errorf("%w: length %d (must be between 4 and 10)", ErrInvalidInput, a.otpLength)
	}

	/* 2. Calculate the max value (e.g., 10^6 = 1,000,000)*/
	max := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(a.otpLength)), nil)

	/* 3. Generate secure random number */
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", err
	}

	/* 4. Dynamically pad the string (e.g., 6 digits becomes %06d) */
	return fmt.Sprintf("%0*d", a.otpLength, n), nil
}

/*
 * computeOTPHash returns the HMAC-SHA256 of code keyed
 * with the dedicated OTP pepper.
 */
func (a *Auth) computeOTPHash(code string) (string, error) {
	/*
	 * An empty pepper indicates that WithOTP was not configured.
	 * WithOTP enforces a minimum pepper length of 32 bytes.
	 */
	if len(a.otpPepper) == 0 {
		return "", ErrOtpPepperNotInitialized
	}
	mac := hmac.New(sha256.New, a.otpPepper)
	mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

/*
SendOTP generates an OTP, saves it to the DB (upsert), and emails it.
Usage: auth.SendOTP("user@example.com")
*/
func (a *Auth) SendOTP(ctx context.Context, userEmail string) error {
	addr, err := mail.ParseAddress(userEmail)
	if err != nil {
		return ErrInvalidEmail
	}
	if a.storage == nil {
		return ErrNotInitialized
	}
	if a.emailSender == nil {
		return ErrSMTPNotInitialized
	}

	/* 1. Generate Code */
	code, err := a.generateOTP()
	if err != nil {
		return fmt.Errorf("failed to generate OTP: %w", err)
	}

	/* 2. Set Expiry in UTC (Uses the config field instead of hardcoded value) */
	if a.otpExpiry <= 0 {
		return fmt.Errorf("%w: duration %v", ErrInvalidInput, a.otpExpiry)
	}
	expiry := time.Now().UTC().Add(a.otpExpiry)

	/* 3. Hash the OTP before storage — plaintext codes must never reach the database. */
	hashedCode, err := a.computeOTPHash(code)
	if err != nil {
		return fmt.Errorf("error hashing the otp: %w", err)
	}

	/* 4. Upsert into DB */
	if err := a.storage.InsertOTP(ctx, addr.Address, hashedCode, expiry); err != nil {
		return fmt.Errorf("db error saving OTP: %w", err)
	}

	/* 5. Send Email */
	subject := "Your Verification Code"
	/* Format to '5 minutes' instead of '5m0s' */
	minutes := int(a.otpExpiry.Minutes())
	body := fmt.Sprintf("Your OTP is: %s\n\nValid for %d minutes.", code, minutes)
	smtpRecipient := strings.Trim((&mail.Address{Address: addr.Address}).String(), "<>")
	err = a.emailSender.SendEmail(ctx, smtpRecipient, subject, body)
	if err != nil {
		_, _ = a.storage.ConsumeOTP(ctx, addr.Address, hashedCode)
		return fmt.Errorf("failed to send email: %w", err)
	}

	return nil
}

/*
VerifyOTP checks if the code is correct and not expired.
If valid, it deletes the OTP to prevent reuse.
Fix: Once the new tests are merged, we must add
the concurrent usage tests in that.
*/
func (a *Auth) VerifyOTP(ctx context.Context, userEmail, inputCode string) error {
	addr, err := mail.ParseAddress(userEmail)
	if err != nil {
		return ErrInvalidEmail
	}
	if a.storage == nil {
		return ErrDatabaseUnavailable
	}

	inputHash, err := a.computeOTPHash(inputCode)
	if err != nil {
		return fmt.Errorf("error hashing the otp: %w", err)
	}

	expiry, err := a.storage.ConsumeOTP(ctx, addr.Address, inputHash)
	if err != nil {
		if errors.Is(err, ErrOTPNotFound) {
			return ErrInvalidOTP
		}
		return fmt.Errorf("%w: %v", ErrDatabaseUnavailable, err)
	}

	if time.Now().After(expiry) {
		return ErrOTPExpired
	}

	return nil
}

/*
startBackgroundCleanup runs in the background and periodically deletes expired
OTPs and refresh tokens from the database.
The cleanup cycle is fixed (5 minutes) to ensure consistent performance
regardless of the configured expiration durations.
*/
func (a *Auth) startBackgroundCleanup(ctx context.Context) {
	/* Fixed 5-minute interval to prevent DB stress */
	ticker := time.NewTicker(5 * time.Minute)
	a.bgWG.Add(1)

	go func() {
		defer a.bgWG.Done()
		/* Ensure the ticker stops when we exit to prevent leaks */
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				/* The Timer ticked: Do the work */
				if a.storage != nil {
					_ = a.storage.CleanupExpiredOTPs(ctx)
					_ = a.CleanupExpiredRefreshTokens(ctx)
				}

			case <-ctx.Done():
				/* The Context was cancelled: STOP EVERYTHING */
				/* This returns from the function, killing the goroutine "neatly" */
				return
			}
		}
	}()
}

func (a *Auth) OTPExists(ctx context.Context, userEmail string) (bool, error) {
	addr, err := mail.ParseAddress(userEmail)
	if err != nil {
		return false, ErrInvalidEmail
	}
	if a.storage == nil {
		return false, ErrDatabaseUnavailable
	}

	_, expiry, err := a.storage.GetOTP(ctx, addr.Address)
	if err != nil {
		if errors.Is(err, ErrOTPNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("%w: %v", ErrDatabaseUnavailable, err)
	}

	if time.Now().After(expiry) {
		return false, nil
	}

	return true, nil
}

func (a *Auth) ListActiveOTPs(ctx context.Context, limit, offset int) ([]string, error) {
	if limit <= 0 || offset < 0 {
		return nil, ErrInvalidInput
	}
	if a.storage == nil {
		return nil, ErrDatabaseUnavailable
	}

	emails, err := a.storage.ListActiveOTPs(ctx, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDatabaseUnavailable, err)
	}

	return emails, nil
}
