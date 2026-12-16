package brand

import (
	bytes "bytes"
	json "encoding/json"
	image "image"
	png "image/png"
	exec "os/exec"
	testing "testing"
)

func TestInitials( t *testing.T ) {
	cases := map[ string ]string{
		"TodoBoard": "TB", "Todo board": "TB", "inventory": "I", "my-cool app": "MC",
		"ProjectPortal v2": "PP", "": "A", "  !! ": "A", "café menu": "CM",
	}
	for name , want := range cases {
		if got := Initials( name ); got != want {
			t.Errorf( "Initials(%q) = %q, want %q" , name , got , want )
		}
	}
}

func TestTheSameNameGetsTheSameAccent( t *testing.T ) {
	if PaletteAccent( "TodoBoard" , LookStyle1 ) != PaletteAccent( " todoboard " , LookStyle1 ) {
		t.Fatal( "accent depends on case or spacing" )
	}
	if From( "TodoBoard" , "#123456" , "" , "" ).Accent != "#123456" {
		t.Fatal( "app.accent is not used" )
	}
	// The same name lands on the same place in each look's palette, and an
	// unknown look is style1.
	if From( "Petal Sample ZX" , "" , "" , "" ).Accent != "#97a7f5" || From( "Petal Sample ZX" , "" , "" , LookStyle2 ).Accent != "#7c3aed" {
		t.Fatal( "palette pick moved" )
	}
	if From( "x" , "" , "" , "other" ).Look != LookStyle1 { t.Fatal( "unknown look is not style1" ) }
}

// The initials have to read on their own icon.
func TestInkReadsOnEveryAccent( t *testing.T ) {
	for look , palette := range Palettes {
		for _ , accent := range palette {
			brand := From( "x" , accent , "" , look )
			if ratio := contrast( brand.Ink , accent ); ratio < 4.5 {
				t.Errorf( "%s %s: ink %s is %.2f" , look , accent , brand.Ink , ratio )
			}
		}
	}
}

// Every palette color, as the Mono theme, holds to the same contrast as
// the built-in themes: theme.js's own maths, run by scripts/check_themes.js.
func TestEveryAccentIsReadable( t *testing.T ) {
	node , err := exec.LookPath( "node" )
	if err != nil { t.Skip( "node is not installed" ) }
	brands := []Brand{}
	for look , palette := range Palettes {
		for _ , accent := range palette { brands = append( brands , From( "x" , accent , "" , look ) ) }
	}
	list , _ := json.Marshal( brands )
	output , err := exec.Command( node , "../../scripts/check_themes.js" , string( list ) ).CombinedOutput()
	if err != nil { t.Fatalf( "%s" , output ) }
}

func TestEveryFileIsMade( t *testing.T ) {
	files := Build( From( "TodoBoard" , "" , "" , "" ) , nil )
	for _ , name := range Paths {
		if len( files[ name ].body ) == 0 || files[ name ].kind == "" {
			t.Errorf( "%s is empty" , name )
		}
	}
	picture , err := png.Decode( bytes.NewReader( files[ "/icon-192.png" ].body ) )
	if err != nil || picture.Bounds().Dx() != 192 { t.Fatalf( "icon-192.png: %v" , err ) }
	// The middle is ink or accent, not transparent: something was drawn.
	if _ , _ , _ , alpha := picture.At( 96 , 96 ).RGBA(); alpha == 0 { t.Fatal( "nothing drawn" ) }
	if bytes.HasPrefix( files[ "/favicon.ico" ].body , []byte{ 0 , 0 , 1 , 0 , 3 , 0 } ) == false {
		t.Fatal( "favicon.ico has no ICO header for three sizes" )
	}
	if bytes.Contains( files[ "/js/brand.js" ].body , []byte( "<" ) ) { t.Fatal( "brand.js is not escaped" ) }
}

// An app's own static/icon.png replaces the monogram in every size.
func TestOwnIconIsUsed( t *testing.T ) {
	own := image.NewRGBA( image.Rect( 0 , 0 , 600 , 600 ) )
	files := Build( From( "TodoBoard" , "" , "" , "" ) , PNG( own ) )
	if bytes.Contains( files[ "/icon.svg" ].body , []byte( "data:image/png;base64," ) ) == false {
		t.Fatal( "icon.svg does not show the app's own icon" )
	}
}
