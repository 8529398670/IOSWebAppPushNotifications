package brand

import (
	bytes "bytes"
	json "encoding/json"
	image "image"
	_ "image/png"
	fs "io/fs"
	sync "sync"

	fiber "github.com/gofiber/fiber/v3"

	config "ipb/server/config"
	static "ipb/server/static"
)

// OwnIcon is the file an app puts in static/ to use its own logo: square,
// 512px or larger. Every size is made from it.
const OwnIcon = "icon.png"

// Icons answers the icon files, the manifest and /js/brand.js. Each is made
// on first ask and kept until a setting or static/icon.png changes.
type Icons struct {
	settings *config.Holder
	fsys     fs.FS

	lock  sync.Mutex
	key   string
	files map[ string ]file
}

type file struct {
	body []byte
	kind string
}

func New( settings *config.Holder , fsys fs.FS ) ( icons *Icons ) {
	icons = &Icons{ settings: settings , fsys: fsys }
	return
}

// Paths are what Register serves. Every page's <head> links them.
var Paths = []string{
	"/favicon.ico", "/icon.svg", "/icon-192.png", "/icon-512.png",
	"/apple-touch-icon.png", "/site.webmanifest", "/js/brand.js",
}

// Register adds the routes. Call it before the static catch-all.
func ( icons *Icons ) Register( app *fiber.App ) {
	for _ , name := range Paths {
		name := name
		app.Get( name , func( c fiber.Ctx ) ( err error ) {
			err = icons.send( c , name )
			return
		} )
	}
}

// send answers like a text asset (server/static): the browser keeps a copy
// but asks every load, so a new color or logo shows on the next page view
// rather than when a week-long cache runs out.
func ( icons *Icons ) send( c fiber.Ctx , name string ) ( err error ) {
	found := icons.current()[ name ]
	tag := static.ETag( found.body )
	c.Set( fiber.HeaderCacheControl , "private, no-cache" )
	c.Set( fiber.HeaderETag , tag )
	if static.ETagMatches( c.Get( fiber.HeaderIfNoneMatch ) , tag ) {
		err = c.SendStatus( fiber.StatusNotModified )
		return
	}
	c.Set( fiber.HeaderContentType , found.kind )
	err = c.Send( found.body )
	return
}

// current is every file for the settings as they are now.
func ( icons *Icons ) current() ( result map[ string ]file ) {
	cfg := icons.settings.Get()
	own , _ := fs.ReadFile( icons.fsys , OwnIcon )
	brand := From( cfg.ProjectName , cfg.Accent , cfg.Initials , cfg.Look )
	key := brand.Name + "\x00" + brand.Initials + "\x00" + brand.Accent + "\x00" + brand.Look + "\x00" + static.ETag( own )

	icons.lock.Lock()
	defer icons.lock.Unlock()
	if icons.files != nil && icons.key == key {
		result = icons.files
		return
	}
	result = Build( brand , own )
	icons.key , icons.files = key , result
	return
}

// Build makes every file. own is static/icon.png's bytes, or nil for the
// monogram; a PNG that does not decode is ignored.
func Build( brand Brand , own []byte ) ( result map[ string ]file ) {
	picture := func( size int , rounded bool ) ( image.Image ) { return brand.Picture( size , rounded ) }
	svg := brand.SVG()
	if len( own ) > 0 {
		if source , _ , err := image.Decode( bytes.NewReader( own ) ); err == nil {
			picture = func( size int , rounded bool ) ( image.Image ) { return Scaled( source , size ) }
			svg = WrapPNG( PNG( Scaled( source , 512 ) ) )
		}
	}
	manifest , _ := json.MarshalIndent( map[ string ]any{
		"name":             brand.Name,
		"short_name":       brand.Name,
		"start_url":        "/",
		"display":          "standalone",
		"theme_color":      brand.Accent,
		"background_color": "#ffffff",
		"icons": []map[ string ]string{
			{ "src": "/icon-192.png" , "sizes": "192x192" , "type": "image/png" },
			{ "src": "/icon-512.png" , "sizes": "512x512" , "type": "image/png" },
			{ "src": "/icon.svg" , "sizes": "any" , "type": "image/svg+xml" },
		},
	} , "" , "  " )
	// json.Marshal escapes <, > and &, so the name cannot close the script.
	script , _ := json.Marshal( brand )
	result = map[ string ]file{
		"/favicon.ico": { ICO( []image.Image{ picture( 16 , true ) , picture( 32 , true ) , picture( 48 , true ) } ) , "image/x-icon" },
		"/icon.svg": { svg , "image/svg+xml" },
		"/icon-192.png": { PNG( picture( 192 , true ) ) , "image/png" },
		"/icon-512.png": { PNG( picture( 512 , true ) ) , "image/png" },
		"/apple-touch-icon.png": { PNG( picture( 180 , false ) ) , "image/png" },
		"/site.webmanifest": { append( manifest , '\n' ) , "application/manifest+json" },
		"/js/brand.js": { []byte( "// The app's accent, monogram and look (server/brand), read by theme.js.\nconst Brand = " + string( script ) + ";\ndocument.documentElement.setAttribute( \"data-look\" , Brand.look );\n" ) , "text/javascript; charset=utf-8" },
	}
	return
}
