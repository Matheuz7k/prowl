package com.prowl.target;

import android.content.Context;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;

final class Lab {

    static final String PUBLIC_DIR = "public";
    static final String SECRET_DIR = "secret";

    private Lab() {
    }

    static void seed(Context context) {
        writeFile(new File(context.getFilesDir(), SECRET_DIR + "/flag.txt"), "PROWL{path_traversal}\n");
        writeFile(new File(context.getFilesDir(), PUBLIC_DIR + "/readme.txt"), "public sample file\n");
        writeFile(new File(context.getFilesDir(), PUBLIC_DIR + "/notice.txt"), "second public file\n");
        NotesDb.get(context).getReadableDatabase();
    }

    private static void writeFile(File file, String content) {
        File parent = file.getParentFile();
        if (parent != null) {
            parent.mkdirs();
        }
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(content.getBytes());
        } catch (IOException e) {
            Log.w("Lab", "seed failed for " + file + ": " + e.getMessage());
        }
    }
}
