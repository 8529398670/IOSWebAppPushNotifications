package routes

import (
	errors "errors"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	db "ipb/server/db"
	logs "ipb/server/logs"
	models "ipb/server/models"
	security "ipb/server/security"
)

// Password sign-in (models/password.go). None of this exists while
// auth.passwords is off -- RequirePasswords answers 404 -- except
// /api/login/options, which is how the signed-out page finds out.
//
// Passwords never reach these routes: password_digest is what the browser
// derived from one (static/js/password.js).

// How many wrong passwords one address gets, across every name. Every attempt
// costs a bcrypt, which is what this protects.
const passwordAddressMaxFailures = 30

type passwordLoginRequest struct {
	Username       string `json:"username"`
	PasswordDigest string `json:"password_digest"`
}

type setPasswordRequest struct {
	Username       string `json:"username"`
	PasswordDigest string `json:"password_digest"`
	// The page always sends it; without two-factor it is ignored.
	Code           string `json:"code,omitempty"`
}

type setPasswordReply struct {
	Ok          bool `json:"ok"`
	HasPassword bool `json:"has_password"`
}

type passwordAccessRequest struct {
	userIDPath
	Allowed bool `json:"allowed" error:"allowed must be true or false"`
}

type passwordAccessReply struct {
	Ok              bool `json:"ok"`
	PasswordBlocked bool `json:"password_blocked"`
}

type loginOptionsReply struct {
	Passwords bool   `json:"passwords"`
	TwoFactor bool   `json:"two_factor" jsonschema_extras:"x-feature=two_factor"`
	Salt      string `json:"salt,omitempty"`
}

// RequirePasswords makes every password route answer 404 while auth.passwords
// is off. Per request, for the same reason as RequireMCP.
func ( handlers *Handlers ) RequirePasswords( c fiber.Ctx ) ( err error ) {
	if handlers.cfg().PasswordsEnabled == false {
		err = notFound( c , "not found" )
		return
	}
	err = c.Next()
	return
}

// getLoginOptions is what the signed-out page needs to know. Public, and the
// same for everyone: the salt is not a secret, and there is deliberately
// nothing here that depends on a username.
//
// The salt is the sign-in page's scope's (security.Guard.HintScope). A scope
// that does not resolve gets a stand-in, the same each time, so the page
// cannot tell a real instance from a made-up one (spec INST-19).
//
// @route("GET /api/login/options", summary="What sign-in offers",
//     tag="Sign-in", access=PUBLIC, feature="passwords", no_switch=True,
// )
func ( handlers *Handlers ) getLoginOptions( c fiber.Ctx , in *apidoc.None ) ( reply *loginOptionsReply , err error ) {
	reply = &loginOptionsReply{
		Passwords: handlers.cfg().PasswordsEnabled,
		TwoFactor: handlers.cfg().TwoFactorEnabled,
	}
	if handlers.cfg().PasswordsEnabled == false { return }
	scope := handlers.Guard.HintScope( c )
	// An instance with passwords switched off answers like one that does not
	// exist: saying "no passwords here" would confirm that it does.
	store , bind_err := handlers.Guard.BindScope( c , scope )
	if bind_err != nil || handlers.passwordsOff( c ) {
		reply.Salt = handlers.Guard.FakeSalt( scope )
		return
	}
	reply.Salt , err = models.InstallSalt( store )
	return
}

// passwordLogin signs in with a password. Unknown name, wrong password, a
// blocked or disabled account: all the same answer, after the same bcrypt. No
// CSRF token, for the same reason as /api/login.
//
// @route("POST /api/login/password", summary="Sign in with a password",
//     tag="Sign-in", access=PUBLIC, feature="passwords", use=[sameOrigin( loginElsewhere )],
// )
func ( handlers *Handlers ) passwordLogin( c fiber.Ctx , in *passwordLoginRequest ) ( reply *signInReply , err error ) {
	name := models.NormalizeUsername( in.Username )
	if len( name ) > 64 { name = name[ :64 ] }
	address := c.IP()
	// The form is for the sign-in page's scope (INST-19); usernames are
	// unique only within one (INST-17), so the lockout counts by both. A
	// scope that does not resolve is refused like a wrong password, after
	// the same bcrypt.
	scope := handlers.Guard.HintScope( c )
	// An instance with passwords switched off is refused like a wrong one.
	store , bind_err := handlers.Guard.BindScope( c , scope )
	if bind_err != nil || handlers.passwordsOff( c ) { store = nil }
	name_key := scope + "|" + name
	// Reserved before the password is checked, so guesses sent in parallel
	// cannot all get past the lockout (see models.AttemptGuard).
	if handlers.PasswordNames.Reserve( name_key ) == false {
		err = refuse( fiber.StatusTooManyRequests , "login_locked" )
		return
	}
	if handlers.PasswordAddresses.Reserve( address ) == false {
		handlers.PasswordNames.Settle( name_key , models.AttemptVoid )
		err = refuse( fiber.StatusTooManyRequests , "login_locked" )
		return
	}
	name_outcome , address_outcome := models.AttemptVoid , models.AttemptVoid
	defer func() {
		handlers.PasswordNames.Settle( name_key , name_outcome )
		handlers.PasswordAddresses.Settle( address , address_outcome )
	}()

	var signed *models.SignIn
	user := models.CheckPassword( store , name , in.PasswordDigest )
	if user != nil {
		if signed , err = models.StartPasswordSignIn( store , user , handlers.signInRules() ); err != nil { return }
	}
	if signed == nil {
		name_outcome , address_outcome = models.AttemptFailed , models.AttemptFailed
		handlers.auditAs( c , logs.Anonymous() , logs.KindAuth , logs.LevelWarn , "password refused" , nil )
		err = refuse( fiber.StatusBadRequest , "invalid_login" )
		return
	}
	name_outcome = models.AttemptPassed
	message := "signed in with a password"
	if signed.Challenge != "" { message = "password accepted, waiting for a code" }
	handlers.auditAs( c , handlers.logUser( c , user.ID , security.MethodSession ) , logs.KindAuth , logs.LevelInfo , message , nil )
	challenge , err := handlers.signIn( c , signed )
	if err != nil { return }
	reply = newSignInReply( challenge )
	return
}

// sessionID is the id of the session this request came with, to leave it
// alone when the account's others end.
func ( handlers *Handlers ) sessionID( c fiber.Ctx ) ( session_id string ) {
	credential , err := handlers.Guard.DecryptCookie( c.Cookies( handlers.cfg().SessionCookieName() ) )
	if err != nil { return }
	session_id = models.SessionID( credential )
	return
}

// setPassword sets the account's username and password, or with an empty
// password_digest removes the password. Session only: a key that could set one
// could turn itself into a session.
//
// @route("POST /api/account/password", summary="Set or clear your password",
//     tag="Account", access=SESSION_ONLY, feature="passwords", errors=(409,),
// )
func ( handlers *Handlers ) setPassword( c fiber.Ctx , in *setPasswordRequest ) ( reply *setPasswordReply , err error ) {
	if handlers.passwordsOff( c ) {
		err = overrideRefusal()
		return
	}
	if refused := keyBornRefusal( c ); refused != nil {
		err = refused
		return
	}
	user_id := security.UserFrom( c ).ID
	cfg := handlers.cfg()
	if handlers.Codes.Reserve( security.AccountKey( c , user_id ) ) == false {
		err = refuse( fiber.StatusTooManyRequests , "two_factor_locked" )
		return
	}
	// Reserved before the code is checked (see models.AttemptGuard). A right
	// code here forgives nothing, as before: only a wrong one counts.
	code_outcome := models.AttemptVoid
	defer func() { handlers.Codes.Settle( security.AccountKey( c , user_id ) , code_outcome ) }()
	set_err := models.SetPassword( handlers.store( c ) , user_id , in.Username , in.PasswordDigest , handlers.sessionID( c ) , in.Code , cfg.TwoFactorEnabled )
	switch {
	case errors.Is( set_err , models.ErrBadUsername ):
		err = refuse( fiber.StatusBadRequest , "bad_username" )
		return
	case errors.Is( set_err , models.ErrBadDigest ):
		err = refuse( fiber.StatusBadRequest , "bad_digest" )
		return
	case errors.Is( set_err , models.ErrUsernameTaken ):
		err = refuse( fiber.StatusConflict , "username_taken" )
		return
	case errors.Is( set_err , models.ErrPasswordBlocked ):
		err = refuse( fiber.StatusForbidden , "password_blocked" )
		return
	case errors.Is( set_err , models.ErrWrongCode ):
		code_outcome = models.AttemptFailed
		err = refuse( fiber.StatusForbidden , "two_factor_wrong" )
		return
	case set_err != nil:
		err = set_err
		return
	}
	message := "password changed"
	if in.PasswordDigest == "" { message = "password removed" }
	handlers.audit( c , logs.KindAuth , message , nil )
	reply = &setPasswordReply{ Ok: true , HasPassword: in.PasswordDigest != "" }
	return
}

// setPasswordAccess is the per-account switch of the owner and, inside an
// instance, of its instance admins (RequireInstanceAdmin, spec INST-29).
// {allowed: false} stops this account's password working and stops it setting
// one.
//
// @route("POST /api/owner/users/{user_id}/password-access", summary="Allow or block an account's password",
//     tag="Owner", role=INSTANCE_ADMIN, feature="passwords", errors=(403,),
// )
func ( handlers *Handlers ) setPasswordAccess( c fiber.Ctx , in *passwordAccessRequest ) ( reply *passwordAccessReply , err error ) {
	block_err := models.SetPasswordBlockedAs( handlers.store( c ) , in.UserID , security.UserFrom( c ).ID , in.Allowed == false )
	if errors.Is( block_err , db.ErrNotFound ) {
		err = refuse( fiber.StatusNotFound , "no such user" )
		return
	}
	if errors.Is( block_err , models.ErrOwnerProtected ) {
		err = refuse( fiber.StatusForbidden , "nobody changes this for the owner" ).coded( apidoc.CodeOwnerProtected )
		return
	}
	if errors.Is( block_err , models.ErrOwnerRequired ) {
		err = refuse( fiber.StatusForbidden , "only the owner can do this to an instance admin" ).coded( apidoc.CodeOwnerRequired )
		return
	}
	if block_err != nil {
		err = block_err
		return
	}
	handlers.audit( c , logs.KindAdmin , "password access set" , fiber.Map{ "user_id": in.UserID , "allowed": in.Allowed } )
	reply = &passwordAccessReply{ Ok: true , PasswordBlocked: in.Allowed == false }
	return
}
