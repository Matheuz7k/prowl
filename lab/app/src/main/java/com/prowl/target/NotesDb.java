package com.prowl.target;

import android.content.ContentValues;
import android.content.Context;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;

class NotesDb extends SQLiteOpenHelper {

    private static NotesDb instance;

    static synchronized NotesDb get(Context context) {
        if (instance == null) {
            instance = new NotesDb(context.getApplicationContext());
        }
        return instance;
    }

    private NotesDb(Context context) {
        super(context, "lab.db", null, 1);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL("CREATE TABLE notes (_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                + "title TEXT, body TEXT, secret TEXT)");
        seedRow(db, "welcome", "public note", "none");
        seedRow(db, "todo", "buy milk", "none");
        seedRow(db, "classified", "launch codes", "PROWL{sqli_canary}");
    }

    private void seedRow(SQLiteDatabase db, String title, String body, String secret) {
        ContentValues values = new ContentValues();
        values.put("title", title);
        values.put("body", body);
        values.put("secret", secret);
        db.insert("notes", null, values);
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        db.execSQL("DROP TABLE IF EXISTS notes");
        onCreate(db);
    }
}
