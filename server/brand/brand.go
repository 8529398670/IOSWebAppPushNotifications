// Package brand is this app's look before anyone picks a theme: one accent
// color and a monogram icon made from the app's name.
//
// Nothing here is a file to replace. The icon, favicon.ico, the home-screen
// icons, the web manifest and /js/brand.js are all worked out from
// app.name, app.accent and app.initials in config.yaml, so a new app has its
// own icon and color from its first run, and changing those settings changes
// every one of them on the next page load. An app with a real logo puts a
// square static/icon.png (512px or larger) in place and every size is made
// from that instead.
//
// The accent is also the Mono theme's main color (theme.js reads it from
// /js/brand.js), so in Mono the tab icon and the buttons on the page match.
package brand

import (
	fmt "fmt"
	fnv "hash/fnv"
	math "math"
	strconv "strconv"
	strings "strings"
	unicode "unicode"
)

// The looks app.look picks between. style1 is the default.
const (
	LookStyle1 = "style1"
	LookStyle2 = "style2"
)

// Palettes are the accents an app gets when app.accent is empty, one list
// per look, picked by a hash of app.name.
var Palettes = map[ string ][]string{
	// style1's accents, each dark enough that its own deep shade reads on it and
	// light enough that near-black text does.
	LookStyle1: {
		"#f28fb3", // rose
		"#f7a072", // peach
		"#f2c14e", // butter
		"#7ccf9e", // mint
		"#7ab8ef", // sky
		"#a99af0", // lavender
		"#d898e6", // lilac
		"#f4938a", // coral
		"#6ccfc6", // teal
		"#97a7f5", // periwinkle
	},
	// style2's accents, deep enough that white reads on them.
	LookStyle2: {
		"#4338ca", // indigo
		"#1d4ed8", // blue
		"#0369a1", // ocean
		"#0f766e", // teal
		"#15803d", // green
		"#a16207", // amber
		"#b93c0a", // orange
		"#be123c", // rose
		"#a21caf", // magenta
		"#7c3aed", // violet
	},
}

// Brand is everything worked out from the three settings.
type Brand struct {
	Name     string `json:"name"`
	Initials string `json:"initials"`
	// Accent is the main color: the icon's ground and the Mono theme's
	// accent in both modes.
	Accent string `json:"accent"`
	// Look is app.look: style1 or style2. brand.js sets it on <html> as
	// data-look, which style.css reads.
	Look string `json:"look"`
	// Ink is the initials on the icon. Style1: the accent's own deep shade.
	// Style2: white, or near-black on an accent too light for white.
	Ink string `json:"ink"`
	// Second and SecondDark are the Mono theme's second color in light
	// and dark mode. Style1: the accent's hue, a shade deeper for a light
	// page and lighter for a dark one. Style2: a slate grey with a little of the
	// accent in it, so the page stays neutral and the accent is the one color
	// on it. TestEveryAccentIsReadable holds every palette color to theme.js's
	// checks.
	Second     string `json:"second"`
	SecondDark string `json:"second_dark"`
}

// From works out the brand. accent, initials and look are the settings as
// written; empty means worked out from name, and the style1 look.
func From( name string , accent string , initials string , look string ) ( result Brand ) {
	name = strings.TrimSpace( name )
	if look != LookStyle2 { look = LookStyle1 }
	if accent == "" { accent = PaletteAccent( name , look ) }
	accent = strings.ToLower( accent )
	if initials == "" { initials = Initials( name ) }
	result = Brand{
		Name:     name,
		Initials: strings.ToUpper( initials ),
		Accent:   accent,
		Look:     look,
	}
	if look == LookStyle2 {
		result.Ink = inkOn( accent )
		result.Second = mix( accent , "#475569" , 15 )
		result.SecondDark = mix( accent , "#94a3b8" , 15 )
	} else {
		result.Ink = deepen( accent , 7 )
		result.Second = deepen( accent , 1.5 )
		result.SecondDark = mix( "#ffffff" , accent , 35 )
	}
	return
}

// PaletteAccent is the look's palette color for this name: the same name
// always gets the same color.
func PaletteAccent( name string , look string ) ( result string ) {
	palette := Palettes[ look ]
	if palette == nil { palette = Palettes[ LookStyle1 ] }
	hasher := fnv.New32a()
	hasher.Write( []byte( strings.ToLower( strings.TrimSpace( name ) ) ) )
	result = palette[ hasher.Sum32() % uint32( len( palette ) ) ]
	return
}

// Initials are the first letters of the name's first two words, where a
// capital inside a word starts a new one: "Todo board" and "TodoBoard" are
// both TB, "inventory" is I. A name with no letter or digit is "A".
func Initials( name string ) ( result string ) {
	words := []string{}
	current := []rune{}
	var previous rune
	for _ , char := range name {
		letter := unicode.IsLetter( char ) || unicode.IsDigit( char )
		starts := letter && unicode.IsUpper( char ) && unicode.IsLower( previous )
		if ( letter == false || starts ) && len( current ) > 0 {
			words = append( words , string( current ) )
			current = []rune{}
		}
		if letter { current = append( current , char ) }
		previous = char
	}
	if len( current ) > 0 { words = append( words , string( current ) ) }
	for index , word := range words {
		if index == 2 { break }
		result += strings.ToUpper( string( []rune( word )[ 0 ] ) )
	}
	if result == "" { result = "A" }
	return
}

// ValidAccent says whether app.accent is usable: empty, or #rrggbb.
func ValidAccent( value string ) ( result bool ) {
	if value == "" { return true }
	if len( value ) != 7 || value[ 0 ] != '#' { return }
	_ , err := strconv.ParseUint( value[ 1: ] , 16 , 32 )
	result = err == nil
	return
}

// ValidInitials says whether app.initials is usable: empty, or one to three
// letters or digits.
func ValidInitials( value string ) ( result bool ) {
	runes := []rune( value )
	if len( runes ) > 3 { return }
	for _ , char := range runes {
		if unicode.IsLetter( char ) == false && unicode.IsDigit( char ) == false { return }
	}
	result = true
	return
}

// ValidLook says whether app.look is usable: empty, style1 or style2.
func ValidLook( value string ) ( result bool ) {
	result = value == "" || value == LookStyle1 || value == LookStyle2
	return
}

// deepen is color mixed toward near-black until it has at least ratio
// contrast with the color itself.
func deepen( color string , ratio float64 ) ( result string ) {
	for percent := 0 ; percent <= 100 ; percent += 2 {
		result = mix( "#16121c" , color , float64( percent ) )
		if contrast( result , color ) >= ratio { return }
	}
	return
}

// inkOn is white when it reads on color, else near-black.
func inkOn( color string ) ( result string ) {
	result = "#ffffff"
	if contrast( result , color ) < 4.5 { result = "#16121c" }
	return
}

// mix is percent of over, the rest under, like theme.js mix.
func mix( over string , under string , percent float64 ) ( result string ) {
	a , b := rgb( over ) , rgb( under )
	mixed := [3]int{}
	for index := range mixed {
		mixed[ index ] = int( math.Round( a[ index ] * percent / 100 + b[ index ] * ( 100 - percent ) / 100 ) )
	}
	result = fmt.Sprintf( "#%02x%02x%02x" , mixed[ 0 ] , mixed[ 1 ] , mixed[ 2 ] )
	return
}

func rgb( hex string ) ( result [3]float64 ) {
	value , _ := strconv.ParseUint( strings.TrimPrefix( hex , "#" ) , 16 , 32 )
	result = [3]float64{ float64( value >> 16 & 0xff ) , float64( value >> 8 & 0xff ) , float64( value & 0xff ) }
	return
}

// luminance is WCAG relative luminance, as in theme.js.
func luminance( hex string ) ( result float64 ) {
	channels := rgb( hex )
	weights := [3]float64{ 0.2126 , 0.7152 , 0.0722 }
	for index , channel := range channels {
		value := channel / 255
		if value <= 0.03928 {
			value = value / 12.92
		} else {
			value = math.Pow( ( value + 0.055 ) / 1.055 , 2.4 )
		}
		result += weights[ index ] * value
	}
	return
}

func contrast( first string , second string ) ( result float64 ) {
	a , b := luminance( first ) , luminance( second )
	result = ( math.Max( a , b ) + 0.05 ) / ( math.Min( a , b ) + 0.05 )
	return
}
