// Package changes tells open pages that something they show has changed, so a
// screen stays up to date with what other people (and background jobs) do,
// without polling.
//
// It sends a nudge, never the data: Tell( scope , "jobs" ) puts the one word
// "jobs" on the wire, and every page watching jobs reads its list again through
// the route it always uses. That keeps access checks, paging and decryption in
// one place, makes a missed nudge cost nothing, and means a nudge can go to
// everyone in a scope: it says no more than "look again".
//
// One stream per browser tab carries every topic that tab watches
// (GET /api/changes?topics=jobs,files), so a page costs one connection however
// many screens it keeps live. static/js/changes.js is the other half; see
// references/architecture.md for adding a live screen.
package changes

import (
	log "log"
	regexp "regexp"
	strings "strings"

	fiber "github.com/gofiber/fiber/v3"

	stream "ipb/server/stream"
)

// Event is the name every nudge goes out under; its data is the topic.
const Event = "change"

// MaxTopics is how many topics one page may watch.
const MaxTopics = 32

// A topic is a fixed word chosen in code, like "jobs" or "files". Never an id
// or a name: it goes to everyone in the scope who asks for it.
var topicPattern = regexp.MustCompile( `^[a-z][a-z0-9_]{0,39}$` )

// Valid is whether topic can be told and watched.
func Valid( topic string ) ( ok bool ) {
	ok = topicPattern.MatchString( topic )
	return
}

// Parse reads a page's comma-separated topics. ok is false when there are none,
// too many, or one is not Valid.
func Parse( list string ) ( topics []string , ok bool ) {
	seen := map[string]bool{}
	for _ , topic := range strings.Split( list , "," ) {
		topic = strings.TrimSpace( topic )
		if Valid( topic ) == false { return }
		if seen[ topic ] { continue }
		seen[ topic ] = true
		topics = append( topics , topic )
	}
	ok = len( topics ) > 0 && len( topics ) <= MaxTopics
	if ok == false { topics = nil }
	return
}

// Notifier is one stream hub per scope. What a page hears never crosses
// instances: a page joins its own scope's hub, and a change is told in the
// scope it happened in. A hub lives in this process, so it reaches nobody
// connected to another one.
type Notifier struct {
	hubs *stream.Hubs
}

// New makes a notifier for at most limit open pages per scope.
func New( limit int ) ( notifier *Notifier ) {
	notifier = &Notifier{ hubs: stream.NewHubs( limit ) }
	return
}

// Tell nudges every page in scope that watches topic. It never blocks, and a
// nil Notifier (a test, a tool) tells nobody.
func ( notifier *Notifier ) Tell( scope string , topic string ) {
	if notifier == nil { return }
	if Valid( topic ) == false {
		log.Printf( "[changes] not a topic: %q" , topic )
		return
	}
	notifier.hubs.Publish( scope , Event , topic )
}

// TellEveryone nudges every page in every scope that watches topic: for what
// belongs to the whole server, like its background jobs. The route behind the
// topic still decides who may read it.
func ( notifier *Notifier ) TellEveryone( topic string ) {
	if notifier == nil { return }
	if Valid( topic ) == false {
		log.Printf( "[changes] not a topic: %q" , topic )
		return
	}
	notifier.hubs.PublishAll( Event , topic )
}

// Serve turns this request into scope's stream of the given topics. still is
// stream.Serve's: asked on every heartbeat, after the request has ended, so it
// must not touch c.
func ( notifier *Notifier ) Serve( c fiber.Ctx , scope string , topics []string , still func() bool ) ( err error ) {
	wanted := map[string]bool{}
	for _ , topic := range topics { wanted[ topic ] = true }
	accept := func( event string , data string ) bool { return event != Event || wanted[ data ] }
	err = stream.ServeOnly( c , notifier.hubs.For( scope ) , accept , still )
	return
}

// Close ends every stream and refuses new ones; main.go calls it on shutdown,
// because a stream never finishes by itself.
func ( notifier *Notifier ) Close() {
	if notifier == nil { return }
	notifier.hubs.Close()
}
