package middleware

import (
	errors "errors"
	log "log"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	config "ipb/server/config"
	errorpage "ipb/server/errorpage"
	logs "ipb/server/logs"
)

// NewErrorHandler answers every error a handler returns. An internal error
// message is never handed to a client: the detail goes to stdout and the
// activity log, and the client gets a generic message and the reference that
// finds it there. A browser loading a page gets the same thing as a page.
//
// A request the server refuses before routing it (a body over the limit) never
// met RequestID or SecurityHeaders; this gives that answer the same reference
// and headers. settings may be nil, which leaves the headers off.
func NewErrorHandler( pages *errorpage.Pages , settings *config.Holder ) ( handler fiber.ErrorHandler ) {
	handler = func( c fiber.Ctx , handler_err error ) ( response_err error ) {
		if RequestIDFrom( c ) == "" {
			assignRequestID( c )
			if settings != nil { setSecurityHeaders( c , settings.Get().SecureCookies ) }
		}
		code := errorStatus( handler_err )
		body := apidoc.ErrorBody( code , statusText( code ) , "" )
		id := ""
		if code >= 500 {
			id = RequestIDFrom( c )
			// Redacted like the log: the path of a login link is the credential.
			log.Printf( "[error] %s %s %s: %v" , id , c.Method() , logs.Redact( c.Path() , "" ) , handler_err )
			body[ "request_id" ] = id
		}
		if pages.Wanted( c ) {
			response_err = pages.Send( c , code , id )
			return
		}
		response_err = c.Status( code ).JSON( body )
		return
	}
	return
}

// errorStatus is the status an error becomes.
func errorStatus( err error ) ( code int ) {
	code = fiber.StatusInternalServerError
	var fiber_err *fiber.Error
	if errors.As( err , &fiber_err ) {
		code = fiber_err.Code
	}
	return
}

func statusText( code int ) ( result string ) {
	switch {
	case code == fiber.StatusNotFound:
		result = "not found"
	case code == fiber.StatusUnauthorized:
		result = "not authenticated"
	case code == fiber.StatusForbidden:
		result = "forbidden"
	case code == fiber.StatusMethodNotAllowed:
		result = "method not allowed"
	case code == fiber.StatusRequestEntityTooLarge:
		result = "request body too large"
	case code == fiber.StatusTooManyRequests:
		result = "too many requests"
	case code >= 500:
		result = "internal error"
	default:
		result = "bad request"
	}
	return
}
