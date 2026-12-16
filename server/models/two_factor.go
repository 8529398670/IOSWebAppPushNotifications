package models

import (
	errors "errors"
	strings "strings"
	time "time"
	unicode "unicode"

	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// Two-factor sign-in: a code from an authenticator app (TOTP), with recovery
// codes for a lost phone. It is optional per person, and auth.two_factor
// decides whether it is offered at all.
//
// The secret has to be readable to check a code, so unlike every other
// credential here it cannot be hashed. It is encrypted on its own with the
// secret key, on top of whatever the record gets, because
// server.encrypt_at_rest can be off.
//
// Asking for the code at sign-in is sign_in.go.

const RecoveryCodeCount = 10

const (
	CodeMethodTOTP     = "totp"
	CodeMethodRecovery = "recovery"
)

var (
	// ErrWrongCode: the code was not right, or was empty, or was already used.
	ErrWrongCode = errors.New( "that code is not right" )
	// ErrTwoFactorOn: setup was started on an account that already has 2FA.
	ErrTwoFactorOn = errors.New( "two-factor sign-in is already on" )
	// ErrTwoFactorOff: something that needs 2FA on an account without it.
	ErrTwoFactorOff = errors.New( "two-factor sign-in is not on" )
)

func ( user *User ) TwoFactorOn() ( result bool ) {
	result = user.TOTPSecret != ""
	return
}

func normalizeRecoveryCode( code string ) ( result string ) {
	var builder strings.Builder
	for _ , character := range strings.ToUpper( code ) {
		if unicode.IsLetter( character ) || unicode.IsDigit( character ) {
			builder.WriteRune( character )
		}
	}
	result = builder.String()
	return
}

func cleanCode( code string ) ( result string ) {
	result = strings.ReplaceAll( strings.TrimSpace( code ) , " " , "" )
	return
}

func matchesTOTP( encrypted_secret string , code string , after_step uint64 , root string ) ( step uint64 , ok bool , err error ) {
	secret , err := encryption.ChaChaDecryptBase64String( encryption.SubKey( root , encryption.PurposeTOTP ) , encrypted_secret )
	if err != nil { return }
	step , ok , err = encryption.TOTPMatch( secret , code , time.Now().Unix() , after_step )
	return
}

func isDigits( code string ) ( result bool ) {
	for _ , character := range code {
		if character < '0' || character > '9' { return }
	}
	result = code != ""
	return
}

// checkCode checks a code against an account and uses it up: a TOTP step can
// not be used twice, and a recovery code is gone once used. Returns
// CodeMethodTOTP or CodeMethodRecovery, or ErrWrongCode.
//
// It changes the user it is given, so the caller decides when that is stored
// -- in the transaction that does whatever the code was for.
func checkCode( user *User , code string , root string ) ( method string , err error ) {
	code = cleanCode( code )
	if code == "" {
		err = ErrWrongCode
		return
	}

	if len( code ) == encryption.TOTPDigits && isDigits( code ) {
		step , ok , match_err := matchesTOTP( user.TOTPSecret , code , user.TOTPLastStep , root )
		if match_err != nil {
			err = match_err
			return
		}
		if ok == false {
			err = ErrWrongCode
			return
		}
		user.TOTPLastStep = step
		method = CodeMethodTOTP
		return
	}

	wanted := encryption.Sha256Hex( normalizeRecoveryCode( code ) )
	kept := []string{}
	found := false
	for _ , stored := range user.RecoveryHashes {
		if encryption.ConstantTimeEqual( stored , wanted ) {
			found = true
			continue
		}
		kept = append( kept , stored )
	}
	if found == false {
		err = ErrWrongCode
		return
	}
	user.RecoveryHashes = kept
	method = CodeMethodRecovery
	return
}

// StartTwoFactorSetup makes a secret for the person to add to their app, and
// holds it until they prove it worked. Starting again replaces it.
func StartTwoFactorSetup( store *db.Store , user_id uint64 ) ( secret string , err error ) {
	new_secret := encryption.TOTPNewSecret()
	encrypted , err := encryption.ChaChaEncryptString( encryption.SubKey( store.Root() , encryption.PurposeTOTP ) , new_secret )
	if err != nil { return }
	err = store.UpdateValue( db.BucketUsers , encryption.Uint64ToBytes( user_id ) ,
		func() any { return &User{} } ,
		func( item any ) ( mutate_err error ) {
			user := item.( *User )
			if user.IsService() {
				mutate_err = ErrServiceAccount
				return
			}
			if user.IsSeat() {
				mutate_err = ErrOwnerSeat
				return
			}
			if user.TwoFactorOn() {
				mutate_err = ErrTwoFactorOn
				return
			}
			user.TOTPPending = encrypted
			return
		} )
	if err == nil { secret = new_secret }
	return
}

// ConfirmTwoFactorSetup turns 2FA on, once a code proves the app has the
// secret. It returns the recovery codes -- the only time they exist in
// readable form. Every session of the account but keep_session_id (the one
// asking) ends with it.
func ConfirmTwoFactorSetup( store *db.Store , user_id uint64 , code string , keep_session_id string ) ( codes []string , err error ) {
	new_codes := make( []string , RecoveryCodeCount )
	hashes := make( []string , RecoveryCodeCount )
	for index := range new_codes {
		new_codes[ index ] = encryption.RecoveryCode()
		hashes[ index ] = encryption.Sha256Hex( normalizeRecoveryCode( new_codes[ index ] ) )
	}
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		key := encryption.Uint64ToBytes( user_id )
		user := &User{}
		if tx_err = tx.Get( db.BucketUsers , key , user ); tx_err != nil { return }
		if user.TwoFactorOn() {
			tx_err = ErrTwoFactorOn
			return
		}
		if user.TOTPPending == "" {
			tx_err = ErrWrongCode
			return
		}
		step , ok , match_err := matchesTOTP( user.TOTPPending , cleanCode( code ) , 0 , store.Root() )
		if match_err != nil {
			tx_err = match_err
			return
		}
		if ok == false {
			tx_err = ErrWrongCode
			return
		}
		user.TOTPSecret = user.TOTPPending
		user.TOTPPending = ""
		user.TOTPLastStep = step
		user.RecoveryHashes = hashes
		if tx_err = tx.Put( db.BucketUsers , key , user ); tx_err != nil { return }
		// S15: turning on two-factor is what someone does who fears another
		// device has their account. Every other session ends with it, or the
		// attacker's would stay signed in past the very step meant to stop it.
		_ , tx_err = destroyOtherSessionsForUser( tx , user_id , keep_session_id )
		return
	} )
	if err == nil { codes = new_codes }
	return
}

// clearTwoFactor takes every trace of 2FA off a user.
func clearTwoFactor( user *User ) {
	user.TOTPSecret = ""
	user.TOTPPending = ""
	user.TOTPLastStep = 0
	user.RecoveryHashes = nil
}

// DisableTwoFactor turns 2FA off, which takes a valid code: a stolen session
// must not be able to remove it.
func DisableTwoFactor( store *db.Store , user_id uint64 , code string ) ( err error ) {
	err = store.UpdateValue( db.BucketUsers , encryption.Uint64ToBytes( user_id ) ,
		func() any { return &User{} } ,
		func( item any ) ( mutate_err error ) {
			user := item.( *User )
			if user.TwoFactorOn() == false {
				mutate_err = ErrTwoFactorOff
				return
			}
			if _ , mutate_err = checkCode( user , code , store.Root() ); mutate_err != nil { return }
			clearTwoFactor( user )
			return
		} )
	return
}
