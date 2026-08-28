package com.prowl.target;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
import android.text.TextUtils;
import android.util.Log;

public class NotesProvider extends ContentProvider {

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs,
                        String sortOrder) {
        SQLiteDatabase db = NotesDb.get(getContext()).getReadableDatabase();
        String columns = projection == null ? "*" : TextUtils.join(", ", projection);
        String sql = "SELECT " + columns + " FROM notes";
        if (selection != null) {
            sql = sql + " WHERE " + selection;
        }
        if (sortOrder != null) {
            sql = sql + " ORDER BY " + sortOrder;
        }
        Log.i("NotesProvider", "query " + sql);
        return db.rawQuery(sql, selectionArgs);
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        SQLiteDatabase db = NotesDb.get(getContext()).getWritableDatabase();
        long id = db.insert("notes", null, values);
        Log.i("NotesProvider", "insert id=" + id);
        return Uri.withAppendedPath(uri, String.valueOf(id));
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        SQLiteDatabase db = NotesDb.get(getContext()).getWritableDatabase();
        int rows = db.update("notes", values, selection, selectionArgs);
        Log.i("NotesProvider", "update rows=" + rows);
        return rows;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        SQLiteDatabase db = NotesDb.get(getContext()).getWritableDatabase();
        int rows = db.delete("notes", selection, selectionArgs);
        Log.i("NotesProvider", "delete rows=" + rows);
        return rows;
    }

    @Override
    public String getType(Uri uri) {
        return "vnd.android.cursor.dir/vnd.prowl.notes";
    }
}
