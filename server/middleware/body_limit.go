package middleware

import (
	io "io"
	strings "strings"

	fiber "github.com/gofiber/fiber/v3"
)

// BodyLimit holds every request body to limit bytes (server.body_limit_bytes,
// spec HTTP-6), but one: the import of an account transfer bundle, which
// streams its body under transfer.max_bytes instead (AUTH-83).
//
// One exempt route is why the server streams request bodies at all
// (fiber.Config.StreamRequestBody): a body over the limit reaches the
// handler unread instead of being refused before any route is known. So the
// limit every other route relies on is held here. A body that says its size
// is refused on that alone, before a byte is read; a chunked one is read up
// to the limit and no further. Either way the refusal is the error handler's
// usual 413, with its reference and headers.
func BodyLimit( limit int ) ( handler fiber.Handler ) {
	handler = func( c fiber.Ctx ) ( err error ) {
		if streamedBody( c.Method() , normalisedPath( c.Path() ) ) {
			err = c.Next()
			return
		}
		request := c.Request()
		length := request.Header.ContentLength()
		if length > limit {
			err = fiber.ErrRequestEntityTooLarge
			return
		}
		if stream := request.BodyStream(); stream != nil && length < 0 {
			body , read_err := io.ReadAll( io.LimitReader( stream , int64( limit ) + 1 ) )
			if read_err != nil {
				err = fiber.ErrBadRequest
				return
			}
			if len( body ) > limit {
				err = fiber.ErrRequestEntityTooLarge
				return
			}
			request.SetBody( body )
		}
		err = c.Next()
		return
	}
	return
}

// streamedBody is exactly POST /api/admin/users/<id>/import: the one route
// that reads its own body, as a stream (routes/transfer.go).
func streamedBody( method string , normalised string ) ( result bool ) {
	parts := strings.Split( normalised , "/" )
	result = method == fiber.MethodPost && len( parts ) == 6 && parts[ 1 ] == "api" && parts[ 2 ] == "admin" && parts[ 3 ] == "users" && parts[ 5 ] == "import"
	return
}
