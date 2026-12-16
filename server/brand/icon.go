package brand

import (
	bytes "bytes"
	base64 "encoding/base64"
	binary "encoding/binary"
	fmt "fmt"
	image "image"
	color "image/color"
	png "image/png"
	strings "strings"
	sync "sync"

	gobold "golang.org/x/image/font/gofont/gobold"
	sfnt "golang.org/x/image/font/sfnt"
	fixed "golang.org/x/image/math/fixed"
	xdraw "golang.org/x/image/draw"
	vector "golang.org/x/image/vector"
	font "golang.org/x/image/font"
)

// The icon is drawn in a 1000-unit square, then scaled to each size. The
// initials are the outlines of Go Bold (golang.org/x/image/font/gofont), so
// the SVG needs no font on the viewer's machine and matches the PNGs exactly.
const canvas = 1000

// step is one piece of a path: M, L, Q or C, with its points.
type step struct {
	op     byte
	points []float32
}

type path []step

var (
	boldFont *sfnt.Font
	fontOnce sync.Once
)

func loadFont() ( result *sfnt.Font ) {
	fontOnce.Do( func() {
		boldFont , _ = sfnt.Parse( gobold.TTF )
	} )
	result = boldFont
	return
}

// background is the icon's ground: a rounded square, or the whole square for
// the home-screen icon, which the phone rounds itself.
func background( rounded bool ) ( result path ) {
	if rounded == false {
		result = path{
			{ 'M' , []float32{ 0 , 0 } } , { 'L' , []float32{ canvas , 0 } },
			{ 'L' , []float32{ canvas , canvas } } , { 'L' , []float32{ 0 , canvas } },
		}
		return
	}
	const radius = 230
	const handle = radius * 0.4477 // 1 - 0.5523: a quarter circle as a cubic
	result = path{
		{ 'M' , []float32{ radius , 0 } },
		{ 'L' , []float32{ canvas - radius , 0 } },
		{ 'C' , []float32{ canvas - handle , 0 , canvas , handle , canvas , radius } },
		{ 'L' , []float32{ canvas , canvas - radius } },
		{ 'C' , []float32{ canvas , canvas - handle , canvas - handle , canvas , canvas - radius , canvas } },
		{ 'L' , []float32{ radius , canvas } },
		{ 'C' , []float32{ handle , canvas , 0 , canvas - handle , 0 , canvas - radius } },
		{ 'L' , []float32{ 0 , radius } },
		{ 'C' , []float32{ 0 , handle , handle , 0 , radius , 0 } },
	}
	return
}

// letters is the initials' outlines, centered on their ink: one letter
// large, two or three smaller so they still fit inside the rounded corners.
func letters( initials string ) ( result path ) {
	face := loadFont()
	if face == nil { return }
	size := map[ int ]float32{ 1: 600 , 2: 470 , 3: 360 }[ len( []rune( initials ) ) ]
	if size == 0 { size = 360 }
	ppem := fixed.Int26_6( size * 64 )
	var buffer sfnt.Buffer
	var pen fixed.Int26_6
	var segments sfnt.Segments
	for _ , char := range initials {
		index , err := face.GlyphIndex( &buffer , char )
		if err != nil { continue }
		loaded , err := face.LoadGlyph( &buffer , index , ppem , nil )
		if err != nil { continue }
		for _ , segment := range loaded {
			for arg := range segment.Args { segment.Args[ arg ].X += pen }
			segments = append( segments , segment )
		}
		advance , err := face.GlyphAdvance( &buffer , index , ppem , font.HintingNone )
		if err == nil { pen += advance }
	}
	if len( segments ) == 0 { return }
	bounds := segments.Bounds()
	unit := func( value fixed.Int26_6 ) float32 { return float32( value ) / 64 }
	shift_x := canvas / 2 - ( unit( bounds.Min.X ) + unit( bounds.Max.X ) ) / 2
	shift_y := canvas / 2 - ( unit( bounds.Min.Y ) + unit( bounds.Max.Y ) ) / 2
	ops := map[ sfnt.SegmentOp ]struct{ op byte ; count int }{
		sfnt.SegmentOpMoveTo: { 'M' , 1 } , sfnt.SegmentOpLineTo: { 'L' , 1 },
		sfnt.SegmentOpQuadTo: { 'Q' , 2 } , sfnt.SegmentOpCubeTo: { 'C' , 3 },
	}
	for _ , segment := range segments {
		kind := ops[ segment.Op ]
		points := make( []float32 , 0 , kind.count * 2 )
		for arg := 0 ; arg < kind.count ; arg++ {
			points = append( points , unit( segment.Args[ arg ].X ) + shift_x , unit( segment.Args[ arg ].Y ) + shift_y )
		}
		result = append( result , step{ kind.op , points } )
	}
	return
}

// d is the path as an SVG path's d attribute.
func ( shape path ) d() ( result string ) {
	var builder strings.Builder
	for index , piece := range shape {
		if piece.op == 'M' && index > 0 { builder.WriteString( "Z" ) }
		builder.WriteByte( piece.op )
		for point , value := range piece.points {
			if point > 0 { builder.WriteByte( ' ' ) }
			fmt.Fprintf( &builder , "%.1f" , value )
		}
	}
	builder.WriteString( "Z" )
	result = builder.String()
	return
}

// fill rasterizes the path onto picture in one color, scaled from the canvas.
func ( shape path ) fill( picture *image.RGBA , paint color.Color ) {
	size := picture.Bounds().Dx()
	scale := float32( size ) / canvas
	rasterizer := vector.NewRasterizer( size , size )
	for index , piece := range shape {
		p := make( []float32 , len( piece.points ) )
		for at , value := range piece.points { p[ at ] = value * scale }
		switch piece.op {
		case 'M':
			if index > 0 { rasterizer.ClosePath() }
			rasterizer.MoveTo( p[ 0 ] , p[ 1 ] )
		case 'L':
			rasterizer.LineTo( p[ 0 ] , p[ 1 ] )
		case 'Q':
			rasterizer.QuadTo( p[ 0 ] , p[ 1 ] , p[ 2 ] , p[ 3 ] )
		case 'C':
			rasterizer.CubeTo( p[ 0 ] , p[ 1 ] , p[ 2 ] , p[ 3 ] , p[ 4 ] , p[ 5 ] )
		}
	}
	rasterizer.ClosePath()
	rasterizer.DrawOp = xdraw.Over
	rasterizer.Draw( picture , picture.Bounds() , image.NewUniform( paint ) , image.Point{} )
}

func paintOf( hex string ) ( result color.RGBA ) {
	channels := rgb( hex )
	result = color.RGBA{ uint8( channels[ 0 ] ) , uint8( channels[ 1 ] ) , uint8( channels[ 2 ] ) , 255 }
	return
}

// SVG is the monogram as an SVG document.
func ( brand Brand ) SVG() ( result []byte ) {
	result = []byte( fmt.Sprintf( `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d">` +
		`<path fill="%s" d="%s"/><path fill="%s" d="%s"/></svg>` + "\n",
		canvas , canvas , brand.Accent , background( true ).d() , brand.Ink , letters( brand.Initials ).d() ) )
	return
}

// Picture is the monogram at size pixels square. rounded false fills the
// whole square, for the home-screen icon.
func ( brand Brand ) Picture( size int , rounded bool ) ( result *image.RGBA ) {
	result = image.NewRGBA( image.Rect( 0 , 0 , size , size ) )
	background( rounded ).fill( result , paintOf( brand.Accent ) )
	shape := letters( brand.Initials )
	if len( shape ) > 0 { shape.fill( result , paintOf( brand.Ink ) ) }
	return
}

// Scaled is a square picture (an app's own static/icon.png) at size pixels.
func Scaled( source image.Image , size int ) ( result *image.RGBA ) {
	result = image.NewRGBA( image.Rect( 0 , 0 , size , size ) )
	xdraw.CatmullRom.Scale( result , result.Bounds() , source , source.Bounds() , xdraw.Over , nil )
	return
}

// PNG encodes a picture.
func PNG( picture image.Image ) ( result []byte ) {
	var buffer bytes.Buffer
	png.Encode( &buffer , picture )
	result = buffer.Bytes()
	return
}

// WrapPNG is an SVG that only shows a PNG: what /icon.svg answers for an app
// with its own static/icon.png, so every page can link the one name.
func WrapPNG( encoded []byte ) ( result []byte ) {
	result = []byte( fmt.Sprintf( `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">` +
		`<image width="512" height="512" href="data:image/png;base64,%s"/></svg>` + "\n",
		base64.StdEncoding.EncodeToString( encoded ) ) )
	return
}

// ICO packs PNGs into a .ico, which every browser reads: one entry per
// picture, each stored as the PNG it already is.
func ICO( pictures []image.Image ) ( result []byte ) {
	encoded := make( [][]byte , len( pictures ) )
	for index , picture := range pictures { encoded[ index ] = PNG( picture ) }
	var buffer bytes.Buffer
	binary.Write( &buffer , binary.LittleEndian , [3]uint16{ 0 , 1 , uint16( len( pictures ) ) } )
	offset := 6 + 16 * len( pictures )
	for index , picture := range pictures {
		side := picture.Bounds().Dx()
		if side >= 256 { side = 0 }
		buffer.Write( []byte{ byte( side ) , byte( side ) , 0 , 0 } )
		binary.Write( &buffer , binary.LittleEndian , [2]uint16{ 1 , 32 } )
		binary.Write( &buffer , binary.LittleEndian , [2]uint32{ uint32( len( encoded[ index ] ) ) , uint32( offset ) } )
		offset += len( encoded[ index ] )
	}
	for _ , data := range encoded { buffer.Write( data ) }
	result = buffer.Bytes()
	return
}
