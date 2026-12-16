package models

import (
	json "encoding/json"
	errors "errors"
	filepath "path/filepath"
	strings "strings"
	time "time"

	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// filesMirror is the files part of a mirror (mirror.go). A new file is
// copied as copyFiles copies one: a new id, a key of its own, the bytes
// sealed again under it. After that only its name and its deleted mark
// travel: a file's bytes never change once it is finished. A file whose
// bytes are missing is skipped and tried again next sync; a delete removes
// the copy's bytes once the sync is kept.
type filesMirror struct{}

func ( filesMirror ) MirrorFields() ( fields MirrorFields ) {
	fields = MirrorFields{ Rename: func( name string , from string , taken func( string ) bool ) string {
		extension := filepath.Ext( name )
		if extension == name { extension = "" }
		return suffixedName( strings.TrimSuffix( name , extension ) , extension , from ,
			func( text string ) bool { return len( text ) <= fileNameMax } , taken )
	} }
	return
}

func ( filesMirror ) MirrorList( tx *db.Tx , user *User ) ( records map[ string ]MirrorRecord , err error ) {
	records = map[ string ]MirrorRecord{}
	err = tx.ForEach( db.BucketFiles , func() any { return &File{} } , func( _ []byte , item any ) bool {
		file := item.( *File )
		if file.UserID != user.ID || file.State != FileReady { return true }
		records[ file.ID ] = fileMirrorRecord( file )
		return true
	} )
	return
}

// fileMirrorRecord is what of a file may travel, and nothing that is this
// side's own (its key).
func fileMirrorRecord( file *File ) ( record MirrorRecord ) {
	encoded , _ := json.Marshal( map[ string ]any{
		"id": file.ID , "user_id": file.UserID , "name": file.Name , "type": file.Type , "size": file.Size ,
		"created_at": file.CreatedAt , "deleted_at": file.DeletedAt ,
	} )
	record = MirrorRecord{}
	json.Unmarshal( encoded , &record )
	return
}

func ( filesMirror ) MirrorWrite( tx *db.Tx , user *User , id string , record MirrorRecord , sync *MirrorSync ) ( new_id string , stored MirrorRecord , err error ) {
	store := tx.Store()
	var name string
	var deleted *time.Time
	json.Unmarshal( record[ "name" ] , &name )
	json.Unmarshal( record[ "deleted_at" ] , &deleted )
	var file *File
	if id != "" {
		file = &File{}
		if err = tx.Get( db.BucketFiles , []byte( id ) , file ); err != nil { return }
	} else {
		var source_id string
		json.Unmarshal( record[ "id" ] , &source_id )
		source := &File{}
		if err = tx.Get( db.BucketFiles , []byte( source_id ) , source ); err != nil { return }
		key , key_err := encryption.ChaChaEncryptString( encryption.SubKey( store.Root() , encryption.PurposeFiles ) , encryption.GenerateKeyHex() )
		if key_err != nil {
			err = key_err
			return
		}
		file = &File{
			ID: encryption.GenerateURLToken( 12 ) , UserID: user.ID , Type: source.Type , Size: source.Size ,
			Chunks: source.Chunks , Received: source.Chunks , State: FileReady , Key: key ,
			CreatedAt: source.CreatedAt , UpdatedAt: time.Now().UTC() ,
		}
		copy_err := copyFileBytes( store , source , file )
		if errors.Is( copy_err , ErrFileMissing ) {
			err = ErrMirrorSkip
			return
		}
		if copy_err != nil {
			err = copy_err
			return
		}
		made := file.ID
		sync.Undo( func() { removeFileData( store , made ) } )
	}
	file.Name = name
	file.DeletedAt = deleted
	file.DeletedBy = 0
	if deleted != nil { file.DeletedBy = user.ID }
	if err = tx.Put( db.BucketFiles , []byte( file.ID ) , file ); err != nil { return }
	new_id , stored = file.ID , fileMirrorRecord( file )
	return
}

func ( filesMirror ) MirrorDelete( tx *db.Tx , user *User , record MirrorRecord , sync *MirrorSync ) ( err error ) {
	store := tx.Store()
	id := recordID( record )
	if err = tx.Delete( db.BucketFiles , []byte( id ) ); err != nil { return }
	sync.After( func() { removeFileData( store , id ) } )
	return
}
