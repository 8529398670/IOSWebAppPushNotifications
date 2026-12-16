package routes

import (
	fiber "github.com/gofiber/fiber/v3"

	changes "ipb/server/changes"
	security "ipb/server/security"
)

type changesRequest struct {
	Topics string `json:"topics" query:"topics" jsonschema_description:"The topics this page watches, comma-separated: lower-case words like jobs or files, at most 32."`
}

// streamChanges is the one stream a page keeps open to hear that something it
// shows has changed (static/js/changes.js). Each event is "change" with a
// topic as its data, and the page reads that topic's list again the way it
// always does; "changed" means look again at everything, and comes first and
// after any nudge was dropped. See server/changes.
//
// A browser session only: EventSource cannot send an Authorization header,
// and a script holding a key can ask the route it cares about instead.
//
// @route("GET /api/changes", summary="Hear when what a page shows has changed",
//     tag="Account", access=SESSION_ONLY, reply_type="text/event-stream", errors=(400,),
// )
func ( handlers *Handlers ) streamChanges( c fiber.Ctx , in *changesRequest ) ( err error ) {
	topics , ok := changes.Parse( in.Topics )
	if ok == false {
		err = refuse( fiber.StatusBadRequest , "bad_topics" )
		return
	}
	// Copied now: the check runs after this request has ended.
	raw := c.Cookies( handlers.cfg().SessionCookieName() )
	err = handlers.Changes.Serve( c , security.ScopeFrom( c ) , topics , func() bool {
		return handlers.Guard.StillSignedIn( raw )
	} )
	return
}
