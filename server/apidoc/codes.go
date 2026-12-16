package apidoc

import (
	fiber "github.com/gofiber/fiber/v3"
)

// Every 4xx answer is {"error": "<sentence for a person>", "code": "<code>"}
// (portal contract v3): a caller shows error and branches on code, never on
// the words. The list is closed: a new code is a contract change, made in the
// go-webserver and python-webserver skills together.
const (
	CodeNotAuthenticated = "not_authenticated" // 401: no credential, or a bad one
	CodeNotAdmin         = "not_admin"         // the route needs an admin
	CodeViewOnly         = "view_only"         // a viewer writing
	CodeSessionOnly      = "session_only"      // an API key on a browser-only route
	CodeOwnerRequired    = "owner_required"    // the ladder: only the owner does this (to an admin)
	CodeOwnerProtected   = "owner_protected"   // the ladder: nobody does this to the owner
	CodeKeyMintingOff    = "key_minting_off"   // the calling key may not make keys
	CodeServiceAccount   = "service_account"   // a sign-in action on a service account
	CodeNotFound         = "not_found"         // no such account, key, link or route
	CodeInvalid          = "invalid"           // a bad request; field names the field when it is one
	CodeConflict         = "conflict"          // a 409
	CodeRateLimited      = "rate_limited"      // a 429
	CodeForbidden        = "forbidden"         // any other 403: a bad csrf token, a cross-origin call
	CodeMaintenance      = "maintenance"       // a 503: the app is in maintenance mode

	// Instances (portal contract v4, spec 14-instances.md).
	CodeOwnerSeat        = "owner_seat"        // 409: the owner's seat has no password, PIN, two-factor or own link
	CodeInstanceFull     = "instance_full"     // 409: the instance is at its account limit
	CodeInstanceQuota    = "instance_quota"    // 413: the instance is at its storage limit
	CodeInstanceOffline  = "instance_offline"  // 503: the instance is being restored
	CodeInstancePurged   = "instance_purged"   // 410: the instance was deleted for good
	CodeTwoFactorNeeded  = "two_factor_needed" // 403: the owner must turn two-factor on first

	// Moving an account to another instance (spec AUTH-80).
	CodeBadBundle         = "bad_bundle"         // 400: the transfer bundle is not well formed
	CodeFormatUnsupported = "format_unsupported" // 409: a bundle format newer than this build reads
	CodeAppMismatch       = "app_mismatch"       // 409: a bundle from another app
	CodeUnknownPart       = "unknown_part"       // 409: a bundle with a part this app has not registered
	CodeTooLarge          = "too_large"          // 413: past transfer.max_bytes, as sent or unpacked
)

// ErrorCodes is the whole list, in the contract's order.
var ErrorCodes = []string{
	CodeNotAuthenticated , CodeNotAdmin , CodeViewOnly , CodeSessionOnly , CodeOwnerRequired ,
	CodeOwnerProtected , CodeKeyMintingOff , CodeServiceAccount , CodeNotFound , CodeInvalid ,
	CodeConflict , CodeRateLimited , CodeForbidden , CodeMaintenance ,
	CodeOwnerSeat , CodeInstanceFull , CodeInstanceQuota , CodeInstanceOffline , CodeInstancePurged ,
	CodeTwoFactorNeeded ,
	CodeBadBundle , CodeFormatUnsupported , CodeAppMismatch , CodeUnknownPart , CodeTooLarge ,
}

// Coded is an error that says how to answer it: a refusal from below the
// routes (models.Refusal), which the route answers with its own status and
// code instead of a 500.
type Coded interface {
	error
	HTTPStatus() int
	HTTPCode() string
}

// StatusCode is the code a refusal gets when nothing more exact was said:
// what its status alone tells. Empty for a status that is not a 4xx.
func StatusCode( status int ) ( code string ) {
	switch {
	case status == fiber.StatusUnauthorized:
		code = CodeNotAuthenticated
	case status == fiber.StatusForbidden:
		code = CodeForbidden
	case status == fiber.StatusNotFound:
		code = CodeNotFound
	case status == fiber.StatusConflict:
		code = CodeConflict
	case status == fiber.StatusTooManyRequests:
		code = CodeRateLimited
	case status >= 400 && status < 500:
		code = CodeInvalid
	}
	return
}

// ErrorBody is the body of a refusal: the sentence, and the code (code, or
// StatusCode's when it is empty).
func ErrorBody( status int , message string , code string ) ( body fiber.Map ) {
	if code == "" { code = StatusCode( status ) }
	body = fiber.Map{ "error": message }
	if code != "" { body[ "code" ] = code }
	return
}

// Refuse sends a refusal outside a declared route's handler: a guard, the
// error handler.
func Refuse( c fiber.Ctx , status int , message string , code string ) ( err error ) {
	err = c.Status( status ).JSON( ErrorBody( status , message , code ) )
	return
}
