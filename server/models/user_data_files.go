package models

import (
	errors "errors"
	io "io"
	os "os"
	filepath "path/filepath"
	strings "strings"
	time "time"

	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// copyFiles is the files part of a copy (user_data.go): each of from's
// finished files becomes a new file of to's, with a new id and a file key of
// its own, its bytes read and sealed again under that key. The two copies
// share nothing, so deleting one never touches the other.
//
// The bytes are written inside the copy's transaction, which holds the
// database's one writer meanwhile: a copy is an admin's rare act, and the
// alternative, writing them first, would leave bytes with no record when
// the transaction fails. A copy that is not kept takes its bytes back
// (CopyOptions.Undo); one the process dies in the middle of leaves strays,
// which SweepFiles removes. A dry run writes no bytes.
//
// A name to already has is the clash rule's; merge is suffix here, and the
// suffix goes before the extension ("notes (from Alice).txt"). A file whose
// bytes are missing is skipped rather than failing the whole copy. The copy
// is not held to the quota: an admin chose to make it.
func copyFiles( tx *db.Tx , from *User , to *User , ids *IDMap , options CopyOptions ) ( report PartReport , err error ) {
	store := tx.Store()
	theirs := []*File{}
	existing := map[ string ]bool{}
	err = tx.ForEach( db.BucketFiles , func() any { return &File{} } , func( _ []byte , item any ) bool {
		file := item.( *File )
		if file.State != FileReady || file.Deleted() { return true }
		switch file.UserID {
		case from.ID:
			theirs = append( theirs , file )
		case to.ID:
			existing[ nameKey( file.Name ) ] = true
		}
		return true
	} )
	if err != nil { return }
	taken := map[ string ]bool{}
	for name := range existing { taken[ name ] = true }
	sub_key := encryption.SubKey( store.Root() , encryption.PurposeFiles )
	for _ , file := range theirs {
		name , skip := fileCopyName( file.Name , existing , taken , options , &report )
		if skip { continue }
		key , key_err := encryption.ChaChaEncryptString( sub_key , encryption.GenerateKeyHex() )
		if key_err != nil {
			err = key_err
			return
		}
		now := time.Now().UTC()
		made := &File{
			ID:        encryption.GenerateURLToken( 12 ),
			UserID:    to.ID,
			Name:      name,
			Type:      file.Type,
			Size:      file.Size,
			Chunks:    file.Chunks,
			Received:  file.Chunks,
			State:     FileReady,
			Key:       key,
			CreatedAt: file.CreatedAt,
			UpdatedAt: now,
		}
		if options.DryRun {
			if info , stat_err := os.Stat( finishedPath( store , file.ID ) ); stat_err != nil || info.Size() != file.sealedSize() {
				report.Skipped++
				continue
			}
		} else {
			copy_err := copyFileBytes( store , file , made )
			if errors.Is( copy_err , ErrFileMissing ) {
				report.Skipped++
				continue
			}
			if copy_err != nil {
				err = copy_err
				return
			}
			options.Undo( func() { removeFileData( store , made.ID ) } )
		}
		taken[ nameKey( name ) ] = true
		if err = tx.Put( db.BucketFiles , []byte( made.ID ) , made ); err != nil { return }
		ids.Set( "files" , file.ID , made.ID )
		report.Copied++
	}
	return
}

// fileCopyName is the name a copied or imported file gets: its own, or by
// the clash rule when existing (the account's own names) has it, with the
// suffix before the extension ("notes (from Alice).txt"); merge is suffix
// here. skip is true when the rule leaves it out, which is counted.
func fileCopyName( name string , existing map[ string ]bool , taken map[ string ]bool , options CopyOptions , report *PartReport ) ( result string , skip bool ) {
	result = name
	if existing[ nameKey( name ) ] == false { return }
	report.Clash( name )
	if options.OnNameClash == ClashSkip {
		report.Skipped++
		skip = true
		return
	}
	extension := filepath.Ext( name )
	if extension == name { extension = "" }
	result = suffixedName( strings.TrimSuffix( name , extension ) , extension , options.FromName ,
		func( text string ) bool { return len( text ) <= fileNameMax } ,
		func( candidate string ) bool { return taken[ nameKey( candidate ) ] } )
	return
}

// copyFileBytes reads source's bytes and seals them again, piece by piece,
// as target's, in the uploads folder first and then moved into place, so a
// half-written copy is never where a finished file is looked for.
func copyFileBytes( store *db.Store , source *File , target *File ) ( err error ) {
	reader , err := OpenFile( store , source )
	if err != nil { return }
	defer reader.Close()
	if err = stageSealed( store , target , reader ); err != nil { return }
	if err = os.Rename( uploadPath( store , target.ID ) , finishedPath( store , target.ID ) ); err != nil {
		os.Remove( uploadPath( store , target.ID ) )
	}
	return
}

// stageSealed reads target.Size plain bytes from plain and seals them, piece
// by piece, under target's id and key into uploads/<target id>, where
// nothing looks for a finished file. Whatever fails, it leaves nothing
// behind; the caller moves the file into place.
func stageSealed( store *db.Store , target *File , plain io.Reader ) ( err error ) {
	target_key , err := encryption.ChaChaDecryptBase64String( encryption.SubKey( store.Root() , encryption.PurposeFiles ) , target.Key )
	if err != nil { return }
	for _ , directory := range []string{ store.FilesDir() , store.UploadsDir() } {
		if err = os.MkdirAll( directory , 0o700 ); err != nil { return }
	}
	staging := uploadPath( store , target.ID )
	written , err := os.OpenFile( staging , os.O_WRONLY | os.O_CREATE | os.O_TRUNC , 0o600 )
	if err != nil { return }
	defer func() {
		if err != nil { os.Remove( staging ) }
	}()
	for index := 0; index < target.Chunks; index++ {
		piece := make( []byte , target.chunkLength( index ) )
		if _ , err = io.ReadFull( plain , piece ); err != nil {
			written.Close()
			return
		}
		sealed , seal_err := encryption.ChaChaEncryptBound( target_key , piece , target.chunkBound( index ) )
		if seal_err == nil { _ , seal_err = written.Write( sealed ) }
		if seal_err != nil {
			err = seal_err
			written.Close()
			return
		}
	}
	if err = written.Sync(); err != nil {
		written.Close()
		return
	}
	err = written.Close()
	return
}
