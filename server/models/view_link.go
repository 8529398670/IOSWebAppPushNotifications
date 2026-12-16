package models

import (
	errors "errors"
	sort "sort"
	strings "strings"
	time "time"
	utf8 "unicode/utf8"

	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// A view link opens one account, read-only, for whoever holds it (portal
// contract capability view_links, spec AUTH-62..68): "look at what Alice
// sees", with no account and no sign-in of the visitor's own.
//
// Redeeming one makes an ordinary browser session for the account, marked
// with the link (Session.ViewLinkID). Loading that session caps its role at
// viewer (security.resolveSession), so the one view-only guard that already
// refuses every viewer write covers it, and it keeps the account's sign-in
// settings (sessions, keys, links, password, PIN, two-factor) out of sight.
// Revoking the link, or its expiry, ends every session it made: LoadSession
// asks the link each time (viewLinkSessionDead).
//
// Unlike a login link, an account may hold many view links at once, each
// with a label, so one can be revoked without the others. The secret is
// random, so it is stored as a sha256 (AUTH-3): redeeming costs one lookup,
// not a bcrypt.
//
// Two choices per link (AUTH-77, AUTH-78): ShowBanner, whether the page says
// it is a view (off by default: the view is read-only either way), and
// AutoOpen, whether the page opens the view without the visitor pressing a
// button. AutoOpen needs unlimited uses: the button exists so a link preview
// cannot spend a visit, and a link with no limit has none to spend.

const (
	ViewLinkLabelMax = 80
	ViewLinkMaxUses  = 1000
	ViewLinkMaxDays  = 365
	// ViewLinkDefaultTTL is how long a link lasts when no expiry is given.
	ViewLinkDefaultTTL = 7 * 24 * time.Hour
	// viewLinkRetention is how long a revoked, expired or used-up link is
	// kept, so the account's list can still show what happened to it.
	viewLinkRetention = 30 * 24 * time.Hour
)

var (
	ErrViewLinkInvalid  = errors.New( "invalid view link" )
	ErrBadViewLink      = errors.New( "label must be at most 80 characters, max_uses 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600" )
	ErrViewLinkNotFound = errors.New( "view link not found" )
	// ErrViewLinkAutoOpen refuses auto_open on a link with a use limit.
	ErrViewLinkAutoOpen = errors.New( "auto_open needs unlimited uses: max_uses 0" )
	// ErrViewLinkNeedsConfirm answers an automatic open of a link that does
	// not allow one. Nothing is spent; the page asks the visitor instead.
	ErrViewLinkNeedsConfirm = errors.New( "this view link opens only when the visitor confirms" )
)

// ViewLink is one link. ID is the record's key and the credential's id part.
type ViewLink struct {
	ID         string     `json:"id"`
	UserID     uint64     `json:"user_id"`
	Label      string     `json:"label"`
	SecretHash string     `json:"secret_hash"`
	MaxUses    int        `json:"max_uses"`
	Uses       int        `json:"uses"`
	ShowBanner bool       `json:"show_banner,omitempty"`
	AutoOpen   bool       `json:"auto_open,omitempty"`
	CreatedBy  uint64     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// ViewLinkRequest is what a caller asks for. MaxUses: nil or 0 is unlimited.
// ExpiresInMinutes: nil is ViewLinkDefaultTTL, 0 never.
type ViewLinkRequest struct {
	Label            string `json:"label,omitempty" jsonschema:"maxLength=80" jsonschema_description:"What the link is for, shown in the list of links. At most 80 characters." error:"label must be at most 80 characters, max_uses 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600"`
	MaxUses          *int   `json:"max_uses,omitempty" jsonschema:"minimum=0,maximum=1000" jsonschema_description:"Visits the link allows: 1-1000, or 0 (the default) for unlimited." error:"label must be at most 80 characters, max_uses 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600"`
	ExpiresInMinutes *int   `json:"expires_in_minutes,omitempty" jsonschema:"minimum=0,maximum=525600" jsonschema_description:"0 never expires. Default 10080 (7 days)." error:"label must be at most 80 characters, max_uses 0 (unlimited) or 1-1000, expires_in_minutes 0 (never) or 1-525600"`
	ShowBanner       bool   `json:"show_banner,omitempty" jsonschema_description:"Show the visitor a banner saying whose account this is, read-only, with a Stop viewing button. Default false: the view is read-only either way, with nothing saying so."`
	AutoOpen         bool   `json:"auto_open,omitempty" jsonschema_description:"Open the view as soon as the link is visited, without the visitor pressing Open view. Needs max_uses 0 (unlimited). Default false."`
}

// ViewLinkInfo is a link as a list shows it: never the secret.
type ViewLinkInfo struct {
	ID         string     `json:"id"`
	UserID     uint64     `json:"user_id"`
	Label      string     `json:"label"`
	MaxUses    int        `json:"max_uses" jsonschema_description:"Visits it allows. 0 when unlimited."`
	Uses       int        `json:"uses" jsonschema_description:"Visits so far."`
	ShowBanner bool       `json:"show_banner" jsonschema_description:"Whether the visitor sees a banner saying this is a read-only view."`
	AutoOpen   bool       `json:"auto_open" jsonschema_description:"Whether the view opens without the visitor pressing Open view."`
	CreatedBy  uint64     `json:"created_by" jsonschema_description:"Who made it: the account itself, or an admin."`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at" jsonschema_description:"null when it never expires."`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	Live       bool       `json:"live" jsonschema_description:"Whether it still opens the account: not revoked, expired or used up."`
}

func ( ViewLinkInfo ) APIName() ( name string ) { name = "ViewLink"; return }

func ( ViewLinkInfo ) APIDoc() ( text string ) { text = "A link that opens one account read-only, with no sign-in. The secret is shown once, when it is made."; return }

func ( link *ViewLink ) expired( now time.Time ) ( result bool ) {
	result = link.ExpiresAt.IsZero() == false && now.After( link.ExpiresAt )
	return
}

func ( link *ViewLink ) usedUp() ( result bool ) {
	result = link.MaxUses > 0 && link.Uses >= link.MaxUses
	return
}

// Live is whether the link still opens its account. A used-up link no longer
// opens it, but the sessions it already made stay until it is revoked or
// expires (liveForSessions).
func ( link *ViewLink ) Live( now time.Time ) ( result bool ) {
	result = link.RevokedAt == nil && link.expired( now ) == false && link.usedUp() == false
	return
}

func ( link *ViewLink ) liveForSessions( now time.Time ) ( result bool ) {
	result = link.RevokedAt == nil && link.expired( now ) == false
	return
}

func ( link *ViewLink ) Info() ( info ViewLinkInfo ) {
	info = ViewLinkInfo{
		ID:         link.ID,
		UserID:     link.UserID,
		Label:      link.Label,
		MaxUses:    link.MaxUses,
		Uses:       link.Uses,
		ShowBanner: link.ShowBanner,
		AutoOpen:   link.AutoOpen,
		CreatedBy:  link.CreatedBy,
		CreatedAt:  link.CreatedAt,
		LastUsedAt: link.LastUsedAt,
		RevokedAt:  link.RevokedAt,
		Live:       link.Live( time.Now().UTC() ),
	}
	if link.ExpiresAt.IsZero() == false {
		expires := link.ExpiresAt
		info.ExpiresAt = &expires
	}
	return
}

// IssueViewLink makes a link to user_id's account and returns its credential,
// shown once. actor_id is who asks: the account itself, an admin held to
// mayActOnTx, or 0 for the operator. The owner seat and service accounts get
// none: there is nothing a person would look at in either.
func IssueViewLink( store *db.Store , user_id uint64 , actor_id uint64 , request ViewLinkRequest ) ( credential string , info ViewLinkInfo , err error ) {
	label := strings.TrimSpace( request.Label )
	ttl := ViewLinkDefaultTTL
	if request.ExpiresInMinutes != nil { ttl = time.Duration( *request.ExpiresInMinutes ) * time.Minute }
	max_uses := 0
	if request.MaxUses != nil { max_uses = *request.MaxUses }
	if utf8.RuneCountInString( label ) > ViewLinkLabelMax || max_uses < 0 || max_uses > ViewLinkMaxUses ||
		ttl < 0 || ttl > ViewLinkMaxDays*24*time.Hour {
		err = ErrBadViewLink
		return
	}
	if request.AutoOpen && max_uses != 0 {
		err = ErrViewLinkAutoOpen
		return
	}
	secret := encryption.GenerateURLToken( 32 )
	now := time.Now().UTC()
	link := &ViewLink{
		ID:         encryption.GenerateURLToken( 12 ),
		UserID:     user_id,
		Label:      label,
		SecretHash: encryption.Sha256Hex( secret ),
		MaxUses:    max_uses,
		ShowBanner: request.ShowBanner,
		AutoOpen:   request.AutoOpen,
		CreatedBy:  actor_id,
		CreatedAt:  now,
	}
	if ttl > 0 { link.ExpiresAt = now.Add( ttl ) }
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		target := &User{}
		if tx_err = tx.Get( db.BucketUsers , encryption.Uint64ToBytes( user_id ) , target ); tx_err != nil { return }
		if tx_err = mayActOnTx( tx , actor_id , target ); tx_err != nil { return }
		if target.IsService() {
			tx_err = ErrServiceAccount
			return
		}
		if target.IsSeat() {
			tx_err = ErrOwnerSeat
			return
		}
		tx_err = tx.Put( db.BucketViewLinks , []byte( link.ID ) , link )
		return
	} )
	if err != nil { return }
	credential = joinCredential( store , link.ID , secret )
	info = link.Info()
	return
}

// RedeemViewLink spends one visit of a link and makes the session it grants,
// in one transaction: two visits racing for the last use cannot both get in,
// and a link revoked meanwhile is refused. Every failure is ErrViewLinkInvalid
// (AUTH-5), except auto (the page opening the link by itself) on a link
// without AutoOpen: that is ErrViewLinkNeedsConfirm, and spends nothing.
func RedeemViewLink( store *db.Store , credential string , session_ttl time.Duration , auto bool ) ( signed *SignIn , err error ) {
	link_id , secret , ok := splitCredential( store , credential )
	if ok == false {
		err = ErrViewLinkInvalid
		return
	}
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		link := &ViewLink{}
		now := time.Now().UTC()
		if tx.Get( db.BucketViewLinks , []byte( link_id ) , link ) != nil ||
			encryption.ConstantTimeEqual( link.SecretHash , encryption.Sha256Hex( secret ) ) == false ||
			link.Live( now ) == false {
			tx_err = ErrViewLinkInvalid
			return
		}
		owner := &User{}
		if tx.Get( db.BucketUsers , encryption.Uint64ToBytes( link.UserID ) , owner ) != nil || owner.Disabled() || owner.IsService() {
			tx_err = ErrViewLinkInvalid
			return
		}
		if auto && link.AutoOpen == false {
			tx_err = ErrViewLinkNeedsConfirm
			return
		}
		link.Uses++
		link.LastUsedAt = &now
		if tx_err = tx.Put( db.BucketViewLinks , []byte( link.ID ) , link ); tx_err != nil { return }
		// A view never asks for a code: it is not a sign-in of the account,
		// and it can do nothing a code would protect.
		ttl := session_ttl
		if link.ExpiresAt.IsZero() == false && link.ExpiresAt.Sub( now ) < ttl { ttl = link.ExpiresAt.Sub( now ) }
		session_id , session_credential , session := newSession( store , owner.ID , ttl )
		session.ViewLinkID = link.ID
		if tx_err = tx.Put( db.BucketSessions , []byte( session_id ) , session ); tx_err != nil { return }
		signed = &SignIn{ UserID: owner.ID , SessionCredential: session_credential }
		return
	} )
	if err != nil { signed = nil }
	return
}

// GetViewLink is one link, for the session's "viewing" note.
func GetViewLink( store *db.Store , link_id string ) ( link *ViewLink , err error ) {
	link = &ViewLink{}
	if err = store.Get( db.BucketViewLinks , []byte( link_id ) , link ); err != nil { link = nil }
	return
}

// ListViewLinks is an account's links, newest first, revoked and expired ones
// included until purge drops them.
func ListViewLinks( store *db.Store , user_id uint64 ) ( links []ViewLinkInfo , err error ) {
	links = []ViewLinkInfo{}
	err = store.ForEach( db.BucketViewLinks , func() any { return &ViewLink{} } , func( _ []byte , item any ) bool {
		link := item.( *ViewLink )
		if link.UserID == user_id { links = append( links , link.Info() ) }
		return true
	} )
	sort.Slice( links , func( a int , b int ) bool { return links[ a ].CreatedAt.After( links[ b ].CreatedAt ) } )
	return
}

// RevokeViewLink stops one of user_id's links and ends every session it made.
// actor_id is held to mayActOnTx, as for IssueViewLink. Someone else's link,
// or an unknown one, is ErrViewLinkNotFound.
func RevokeViewLink( store *db.Store , user_id uint64 , link_id string , actor_id uint64 ) ( info ViewLinkInfo , ended int , err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		if tx_err = mayActOnIDTx( tx , actor_id , user_id ); tx_err != nil { return }
		link := &ViewLink{}
		if tx.Get( db.BucketViewLinks , []byte( link_id ) , link ) != nil || link.UserID != user_id {
			tx_err = ErrViewLinkNotFound
			return
		}
		if link.RevokedAt == nil {
			now := time.Now().UTC()
			link.RevokedAt = &now
			if tx_err = tx.Put( db.BucketViewLinks , []byte( link.ID ) , link ); tx_err != nil { return }
		}
		ended , tx_err = tx.DeleteWhere( db.BucketSessions , func() any { return &Session{} } , func( _ []byte , item any ) bool {
			return item.( *Session ).ViewLinkID == link_id
		} )
		info = link.Info()
		return
	} )
	return
}

// revokeViewLinksForUserTx revokes every live link an account holds, inside
// RevokeAllCredentials: a view link is a way in, if only to look. The
// sessions they made go with the account's other sessions there.
func revokeViewLinksForUserTx( tx *db.Tx , user_id uint64 ) ( revoked int , err error ) {
	now := time.Now().UTC()
	live := []*ViewLink{}
	err = tx.ForEach( db.BucketViewLinks , func() any { return &ViewLink{} } , func( _ []byte , item any ) bool {
		link := item.( *ViewLink )
		if link.UserID == user_id && link.RevokedAt == nil { live = append( live , link ) }
		return true
	} )
	if err != nil { return }
	for _ , link := range live {
		link.RevokedAt = &now
		if err = tx.Put( db.BucketViewLinks , []byte( link.ID ) , link ); err != nil { return }
	}
	revoked = len( live )
	return
}

// deleteViewLinksForUserTx removes every link an account holds, inside
// DeleteUser.
func deleteViewLinksForUserTx( tx *db.Tx , user_id uint64 ) ( err error ) {
	_ , err = tx.DeleteWhere( db.BucketViewLinks , func() any { return &ViewLink{} } , func( _ []byte , item any ) bool {
		return item.( *ViewLink ).UserID == user_id
	} )
	return
}

// viewLinkSessionDead is true for a session a view link made once the link
// is revoked, expired or gone. Revoking already deletes such sessions; this
// covers expiry, which nothing runs at.
func viewLinkSessionDead( store *db.Store , session *Session ) ( dead bool ) {
	if session.ViewLinkID == "" { return }
	link := &ViewLink{}
	dead = store.Get( db.BucketViewLinks , []byte( session.ViewLinkID ) , link ) != nil || link.liveForSessions( time.Now().UTC() ) == false
	return
}

// PurgeViewLinks drops links revoked or expired more than viewLinkRetention
// ago, from the hourly purge.
func PurgeViewLinks( store *db.Store ) ( removed int , err error ) {
	now := time.Now().UTC()
	removed , err = store.DeleteWhere( db.BucketViewLinks , func() any { return &ViewLink{} } , func( _ []byte , item any ) bool {
		link := item.( *ViewLink )
		if link.RevokedAt != nil && now.Sub( *link.RevokedAt ) > viewLinkRetention { return true }
		return link.expired( now ) && now.Sub( link.ExpiresAt ) > viewLinkRetention
	} )
	return
}
