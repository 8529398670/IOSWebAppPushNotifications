package models

import (
	fmt "fmt"
	time "time"

	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// Revoked counts what RevokeAllCredentials took away, or what DeleteUser
// removed along with the account -- the same things either way.
type Revoked struct {
	Sessions   int `json:"sessions"`
	LoginLinks int `json:"login_links"`
	APIKeys    int `json:"api_keys" jsonschema_extras:"x-feature=api_keys"`
	Passwords  int `json:"passwords" jsonschema_extras:"x-feature=passwords"`
}

// APIName names it in the API docs (see server/apidoc).
func ( Revoked ) APIName() ( name string ) { name = "Revoked"; return }

// RevokeAllCredentials is the "this account may be compromised" operation:
// every session is deleted, the live login link is deleted, the password
// is removed, and every live API key is revoked, in one transaction.
// Afterwards nothing issued before this moment can act as the account; the way
// back in is a new login link from an admin. The login links those keys made
// for other accounts, and the browsers those signed in, end too
// (voidWhatKeysMadeTx).
//
// 2FA stays. It is not something that can be used to get in, and a person
// whose password leaked should not lose it; if it is what went wrong (they
// lost the phone, or someone enrolled their own), ResetTwoFactor is the
// separate step.
//
// It is deliberately separate from the two operations it is easy to mistake
// it for. Issuing a new login link replaces the old link but leaves existing
// sessions alone (someone adding a second device should not be signed out of
// the first), and disabling leaves API keys alone (an account disabled for an
// afternoon should not need every integration re-keyed). Neither is a reset.
//
// allow_owner is false for the web route, so no admin can cut the owner off,
// and true for the CLI and control socket: when it is the owner's own
// credentials that leaked, an operator with shell access still needs this.
func RevokeAllCredentials( store *db.Store , user_id uint64 , allow_owner bool ) ( revoked Revoked , err error ) {
	revoked , err = revokeAllCredentials( store , user_id , allow_owner , 0 )
	return
}

// RevokeAllCredentialsAs is the web route's RevokeAllCredentials: the owner is
// refused, and only the owner revokes another admin (mayActOnTx).
func RevokeAllCredentialsAs( store *db.Store , user_id uint64 , actor_id uint64 ) ( revoked Revoked , err error ) {
	revoked , err = revokeAllCredentials( store , user_id , false , actor_id )
	return
}

func revokeAllCredentials( store *db.Store , user_id uint64 , allow_owner bool , actor_id uint64 ) ( revoked Revoked , err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		user_key := encryption.Uint64ToBytes( user_id )
		user := &User{}
		if tx_err = tx.Get( db.BucketUsers , user_key , user ); tx_err != nil { return }
		if allow_owner == false {
			if tx_err = refuseOwnerTx( tx , user_id ); tx_err != nil { return }
		}
		if tx_err = mayActOnTx( tx , actor_id , user ); tx_err != nil { return }
		if revoked.Sessions , tx_err = destroySessionsForUser( tx , user_id ); tx_err != nil { return }
		if revoked.LoginLinks , tx_err = deletePendingLoginTokens( tx , user_id ); tx_err != nil { return }
		if _ , tx_err = revokeViewLinksForUserTx( tx , user_id ); tx_err != nil { return }
		if tx_err = deleteChallengesForUser( tx , user_id ); tx_err != nil { return }
		// A subscription outlives a session, so this is what stops a lost phone.
		if tx_err = deletePushSubscriptionsTx( tx , user_id ); tx_err != nil { return }
		if user.HasPassword() { revoked.Passwords = 1 }
		user.PasswordHash = ""
		if tx_err = tx.Put( db.BucketUsers , user_key , user ); tx_err != nil { return }

		live := []*APIKey{}
		tx_err = tx.ForEach( db.BucketAPIKeys ,
			func() any { return &APIKey{} } ,
			func( key []byte , item any ) bool {
				stored := item.( *APIKey )
				if stored.UserID == user_id && stored.Live() {
					live = append( live , stored )
				}
				return true
			} )
		if tx_err != nil { return }
		now := time.Now().UTC()
		for _ , key := range live {
			key.RevokedAt = &now
			if tx_err = tx.Put( db.BucketAPIKeys , []byte( key.ID ) , key ); tx_err != nil { return }
		}
		revoked.APIKeys = len( live )
		// What those keys made in other accounts -- links not yet used, and
		// the browsers those signed in -- ends with them (S22).
		tx_err = voidWhatKeysMadeTx( tx , user_id )
		return
	} )
	if err != nil { revoked = Revoked{} }
	return
}

// DeleteUser removes an account and everything it could sign in with -- every
// session, every login link (used or not), every API key row -- in one
// transaction. Unlike disabling, it cannot be undone: the id is never reused
// (see CreateUser), so the account cannot come back even by accident. The
// login links its API keys made for other accounts, and the browsers those
// signed in, end too (voidWhatKeysMadeTx).
//
// actor_id is who is asking. Zero means the operator, through the CLI or the
// control socket, who may delete any account but the owner. Anyone else is
// an admin acting through the web, and the rules are:
//
//   - nobody deletes themselves (ErrDeleteSelf);
//   - nobody deletes the owner (ErrOwnerProtected) -- transfer it first;
//   - only the owner deletes another admin (ErrOwnerRequired).
//
// The checks run inside the transaction, so ownership moving between a check
// and the delete cannot let a delete through that the new state would refuse.
//
// Records an app adds that point at a user id are not touched here. When you
// add one, decide whether it should go with the account (delete it in this
// transaction) or outlive it (render a missing user as "#<id>").
func DeleteUser( store *db.Store , user_id uint64 , actor_id uint64 ) ( removed Revoked , err error ) {
	removed , err = deleteUser( store , user_id , actor_id , false )
	return
}

// DeleteMovedUser is DeleteUser for an account that moved to another
// instance (AUTH-89): first, in the same transaction, every part's Left
// removes what the move carried.
func DeleteMovedUser( store *db.Store , user_id uint64 , actor_id uint64 ) ( removed Revoked , err error ) {
	removed , err = deleteUser( store , user_id , actor_id , true )
	return
}

func deleteUser( store *db.Store , user_id uint64 , actor_id uint64 , moved bool ) ( removed Revoked , err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		target := &User{}
		if tx_err = tx.Get( db.BucketUsers , encryption.Uint64ToBytes( user_id ) , target ); tx_err != nil { return }
		if actor_id != 0 && actor_id == user_id {
			tx_err = ErrDeleteSelf
			return
		}
		// The operator may delete anyone but the owner; an admin goes by the
		// rule every account action does.
		if tx_err = refuseOwnerTx( tx , user_id ); tx_err != nil { return }
		if tx_err = mayActOnTx( tx , actor_id , target ); tx_err != nil { return }
		if moved {
			for _ , part := range userDataParts {
				if part.Left == nil { continue }
				if tx_err = part.Left( tx , target ); tx_err != nil {
					tx_err = fmt.Errorf( "removing %s of an account that moved: %w" , part.Name , tx_err )
					return
				}
			}
		}

		if removed.Sessions , tx_err = destroySessionsForUser( tx , user_id ); tx_err != nil { return }
		if removed.LoginLinks , tx_err = deleteLoginTokensForUser( tx , user_id ); tx_err != nil { return }
		if tx_err = deleteViewLinksForUserTx( tx , user_id ); tx_err != nil { return }
		if tx_err = deleteMirrorsForUserTx( tx , user_id ); tx_err != nil { return }
		if tx_err = deleteChallengesForUser( tx , user_id ); tx_err != nil { return }
		if tx_err = deletePushRecordsForUserTx( tx , user_id ); tx_err != nil { return }
		if target.HasPassword() { removed.Passwords = 1 }
		// Before the key rows go: voidWhatKeysMadeTx finds the keys by
		// account, and what they made in other accounts ends with them (S22).
		if tx_err = voidWhatKeysMadeTx( tx , user_id ); tx_err != nil { return }
		removed.APIKeys , tx_err = tx.DeleteWhere( db.BucketAPIKeys ,
			func() any { return &APIKey{} } ,
			func( key []byte , item any ) bool {
				return item.( *APIKey ).UserID == user_id
			} )
		if tx_err != nil { return }
		tx_err = tx.Delete( db.BucketUsers , encryption.Uint64ToBytes( user_id ) )
		return
	} )
	if err != nil { removed = Revoked{} }
	return
}

// ResetTwoFactor takes 2FA off an account whose person lost both the phone and
// the recovery codes. Sign-ins waiting on a code end with it, and so does every
// session the account holds.
//
// actor_id is who is asking. Zero means the operator, through the CLI or the
// control socket, who may reset anyone: that is the way back for an owner
// locked out. Through the web the rules are DeleteUser's, because this lets
// someone in who could not get in before:
//
//   - nobody resets themselves (ErrResetSelf);
//   - nobody resets the owner (ErrOwnerProtected);
//   - only the owner resets another admin (ErrOwnerRequired).
func ResetTwoFactor( store *db.Store , user_id uint64 , actor_id uint64 ) ( err error ) {
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		key := encryption.Uint64ToBytes( user_id )
		target := &User{}
		if tx_err = tx.Get( db.BucketUsers , key , target ); tx_err != nil { return }
		if actor_id != 0 && actor_id == user_id {
			tx_err = ErrResetSelf
			return
		}
		if tx_err = mayActOnTx( tx , actor_id , target ); tx_err != nil { return }
		clearTwoFactor( target )
		if tx_err = tx.Put( db.BucketUsers , key , target ); tx_err != nil { return }
		if tx_err = deleteChallengesForUser( tx , user_id ); tx_err != nil { return }
		// S15: a reset is the way back in for someone who lost their device,
		// and the device may be in someone else's hands. Every session the
		// account holds ends with it; they sign in afresh.
		_ , tx_err = destroySessionsForUser( tx , user_id )
		return
	} )
	return
}
