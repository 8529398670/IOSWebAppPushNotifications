package mcp

import (
	bytes "bytes"
	json "encoding/json"
	strconv "strconv"
)

// The checks below are the Python template's (app/mcp/protocol.py), value for
// value, so that one client sees the same answer from either server.

// message is a POST /mcp body once it is known to be one JSON object.
type message struct {
	fields map[ string ]json.RawMessage
}

// parseMessage reads a body. malformed is a body that is not JSON at all, and
// batch a JSON array; neither is a message. Anything else that is JSON but not
// an object comes back as a message with no fields, which is "invalid request".
func parseMessage( body []byte ) ( parsed message , malformed bool , batch bool ) {
	body = bytes.TrimSpace( body )
	if json.Valid( body ) == false {
		malformed = true
		return
	}
	if body[ 0 ] == '[' {
		batch = true
		return
	}
	if body[ 0 ] == '{' {
		json.Unmarshal( body , &parsed.fields )
	}
	return
}

// valid is a JSON-RPC 2.0 request: "jsonrpc" is "2.0" and "method" a string.
func ( parsed message ) valid() ( result bool ) {
	var version , method string
	if json.Unmarshal( parsed.fields[ "jsonrpc" ] , &version ) != nil || version != "2.0" { return }
	raw := parsed.fields[ "method" ]
	// null unmarshals into a string without complaint, and is not one.
	result = len( raw ) > 0 && raw[ 0 ] == '"' && json.Unmarshal( raw , &method ) == nil
	return
}

func ( parsed message ) method() ( method string ) {
	json.Unmarshal( parsed.fields[ "method" ] , &method )
	return
}

// id is the request's id as sent, for an answer to echo; null when it has none.
func ( parsed message ) id() ( id json.RawMessage ) {
	id = parsed.fields[ "id" ]
	if len( id ) == 0 { id = json.RawMessage( "null" ) }
	return
}

// notification is a message with no "id" at all.
func ( parsed message ) notification() ( result bool ) {
	_ , has := parsed.fields[ "id" ]
	result = has == false
	return
}

// idAllowed is an id that is a string or an integer. null, true, false, an
// object, an array, and a number with a fraction or exponent are not.
func idAllowed( id json.RawMessage ) ( result bool ) {
	if len( id ) == 0 { return }
	if id[ 0 ] == '"' {
		result = true
		return
	}
	if id[ 0 ] != '-' && ( id[ 0 ] < '0' || id[ 0 ] > '9' ) { return }
	result = bytes.ContainsAny( id , ".eE" ) == false
	return
}

// object reads the params or arguments of a request. Absent and every empty
// value (null, false, 0, "", [], {}) mean an empty object, as `value or {}` does
// in Python; any other value that is not an object is not an object.
func object( raw json.RawMessage ) ( result json.RawMessage , ok bool ) {
	result = json.RawMessage( "{}" )
	raw = bytes.TrimSpace( raw )
	if len( raw ) == 0 || isEmpty( raw ) {
		ok = true
		return
	}
	if raw[ 0 ] == '{' {
		result = raw
		ok = true
	}
	return
}

// isEmpty is a JSON value Python would call falsy.
func isEmpty( raw json.RawMessage ) ( result bool ) {
	switch raw[ 0 ] {
	case 'n' , 'f':
		result = true
	case '"':
		result = string( raw ) == `""`
	case '[':
		result = string( bytes.Join( bytes.Fields( raw ) , nil ) ) == "[]"
	case '{':
		result = string( bytes.Join( bytes.Fields( raw ) , nil ) ) == "{}"
	case 't':
	default:
		number , err := strconv.ParseFloat( string( raw ) , 64 )
		result = err == nil && number == 0
	}
	return
}
