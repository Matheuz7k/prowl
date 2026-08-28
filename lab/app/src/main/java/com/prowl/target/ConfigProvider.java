package com.prowl.target;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;

public class ConfigProvider extends ContentProvider {

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs,
                        String sortOrder) {
        SharedPreferences prefs = getContext().getSharedPreferences("lab", 0);
        MatrixCursor cursor = new MatrixCursor(new String[] {"key", "value"});
        cursor.addRow(new Object[] {"api_key", "PROWL{config_leak}"});
        cursor.addRow(new Object[] {"backend", "https://api.lab.prowl.test"});
        cursor.addRow(new Object[] {"session_token",
                "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoibGFiIn0.c2lnbmF0dXJlX3BsYWNlaG9sZGVy"});
        cursor.addRow(new Object[] {"support_email", "victim@lab.prowl.test"});
        cursor.addRow(new Object[] {"is_admin", String.valueOf(prefs.getBoolean("is_admin", false))});
        return cursor;
    }

    @Override
    public String getType(Uri uri) {
        return "vnd.android.cursor.dir/vnd.prowl.config";
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        return 0;
    }
}
