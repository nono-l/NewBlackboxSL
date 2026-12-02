package top.niunaijun.blackboxa.util

import android.os.Handler
import android.os.Looper
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.Log
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.FileReader
import java.io.FileWriter
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.concurrent.Executors

object AsyncResourceShareOptimizer {
    private const val TAG = "AsyncResourceShare"

    private const val INDEX_FILE_NAME = ".share_index"
    private const val OFFSET_FILE_NAME = ".synced_offset"

    private const val MIN_SHARE_SIZE_BYTES = 512L * 1024L

    private val EXCLUDED_DIRS = setOf(
        "databases", "shared_prefs", "code_cache", "app_webview", "no_backup", "lib"
    )

    private val EXCLUDED_EXTS = setOf(
        ".db", ".db-wal", ".db-shm", ".db-journal", ".sqlite", ".sqlite3",
        ".xml", ".prop", ".properties", ".lock", ".lck", ".pid"
    )

    private val EXCLUDED_KEYWORDS = arrayOf(
        "account", "user", "login", "auth", "token", "session", "cookie", "save", "pref", "player"
    )

    private val FORCE_RESOURCE_EXTS = setOf(
        ".bundle", ".unity3d", ".pak", ".obb", ".acb", ".awb", ".usm", ".mp4", ".ogg", ".wav"
    )

    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())

    fun interface OnReadyCallback {
        fun onReady()
    }

    @JvmStatic
    fun prepareAndLaunch(
        userDataDir: File,
        sharedDataDir: File,
        callback: OnReadyCallback
    ) {
        val indexFile = File(sharedDataDir, INDEX_FILE_NAME)
        val offsetFile = File(userDataDir, OFFSET_FILE_NAME)

        if (!indexFile.exists() || readOffset(offsetFile) >= indexFile.length()) {
            callback.onReady()
            return
        }

        ioExecutor.execute {
            try {
                syncIncrementalLinks(userDataDir, sharedDataDir, indexFile, offsetFile)
            } catch (e: Exception) {
                Log.e(TAG, "差分リンク同期に失敗", e)
            } finally {
                mainHandler.post { callback.onReady() }
            }
        }
    }

    @JvmStatic
    fun scheduleCollectInBackground(userDataDir: File, sharedDataDir: File) {
        ioExecutor.execute {
            if (!userDataDir.exists()) return@execute
            try {
                if (!sharedDataDir.exists()) sharedDataDir.mkdirs()

                val indexFile = File(sharedDataDir, INDEX_FILE_NAME)
                val indexedPaths = loadIndexedPaths(indexFile)

                BufferedWriter(FileWriter(indexFile, true)).use { writer ->
                    scanAndCollect(userDataDir, userDataDir, sharedDataDir, indexedPaths, writer)
                    writer.flush()
                }

                writeOffset(File(userDataDir, OFFSET_FILE_NAME), indexFile.length())
            } catch (e: Exception) {
                Log.e(TAG, "バックグラウンド収集に失敗", e)
            }
        }
    }

    private fun syncIncrementalLinks(
        userDataDir: File,
        sharedDataDir: File,
        indexFile: File,
        offsetFile: File
    ) {
        val lastOffset = readOffset(offsetFile)
        val currentLength = indexFile.length()
        if (lastOffset >= currentLength) return

        RandomAccessFile(indexFile, "r").use { raf ->
            raf.seek(lastOffset)
            var line: String?
            while (raf.readLine().also { line = it } != null) {
                val raw = line ?: continue
                val relativePath = String(raw.toByteArray(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8).trim()
                if (relativePath.isEmpty()) continue

                val sharedFile = File(sharedDataDir, relativePath)
                if (!sharedFile.exists()) continue

                val userFile = File(userDataDir, relativePath)
                ensureSymlink(sharedFile, userFile)
            }
            writeOffset(offsetFile, raf.filePointer)
        }
    }

    private fun scanAndCollect(
        rootUserDir: File,
        currentDir: File,
        sharedRoot: File,
        indexedPaths: MutableSet<String>,
        indexWriter: BufferedWriter
    ) {
        val children = currentDir.listFiles() ?: return

        for (file in children) {
            if (isSymlink(file)) continue
            if (file.name == OFFSET_FILE_NAME) continue

            if (file.isDirectory) {
                if (currentDir == rootUserDir && EXCLUDED_DIRS.contains(file.name)) {
                    continue
                }
                scanAndCollect(rootUserDir, file, sharedRoot, indexedPaths, indexWriter)
            } else if (shouldShareFile(file)) {
                val relativePath = getRelativePath(rootUserDir, file)
                val sharedFile = File(sharedRoot, relativePath)

                if (moveAndLink(file, sharedFile) && indexedPaths.add(relativePath)) {
                    indexWriter.write(relativePath)
                    indexWriter.newLine()
                }
            }
        }
    }

    private fun shouldShareFile(file: File): Boolean {
        val name = file.name.lowercase(Locale.ROOT)
        for (ext in EXCLUDED_EXTS) {
            if (name.endsWith(ext)) return false
        }
        for (kw in EXCLUDED_KEYWORDS) {
            if (name.contains(kw)) return false
        }
        for (ext in FORCE_RESOURCE_EXTS) {
            if (name.endsWith(ext)) return true
        }
        return file.length() >= MIN_SHARE_SIZE_BYTES
    }

    private fun moveAndLink(userFile: File, sharedFile: File): Boolean {
        return try {
            sharedFile.parentFile?.let { if (!it.exists()) it.mkdirs() }

            if (!sharedFile.exists()) {
                if (!userFile.renameTo(sharedFile)) {
                    copyFile(userFile, sharedFile)
                    userFile.delete()
                }
            } else {
                userFile.delete()
            }

            Os.symlink(sharedFile.absolutePath, userFile.absolutePath)
            true
        } catch (e: Exception) {
            Log.e(TAG, "共有移動失敗: ${userFile.absolutePath}", e)
            false
        }
    }

    private fun ensureSymlink(sharedFile: File, userFile: File) {
        try {
            if (isSymlink(userFile)) {
                val target = Os.readlink(userFile.absolutePath)
                if (sharedFile.absolutePath == target) return
                userFile.delete()
            } else if (userFile.exists()) {
                userFile.delete()
            }

            userFile.parentFile?.let { if (!it.exists()) it.mkdirs() }
            Os.symlink(sharedFile.absolutePath, userFile.absolutePath)
        } catch (e: Exception) {
            Log.e(TAG, "リンク作成失敗: ${userFile.absolutePath}", e)
        }
    }

    private fun loadIndexedPaths(indexFile: File): MutableSet<String> {
        val set = HashSet<String>()
        if (!indexFile.exists()) return set
        try {
            BufferedReader(FileReader(indexFile)).use { reader ->
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    set.add(line!!.trim())
                }
            }
        } catch (e: IOException) {
            Log.e(TAG, "インデックス読込失敗", e)
        }
        return set
    }

    private fun readOffset(offsetFile: File): Long {
        if (!offsetFile.exists()) return 0L
        return try {
            BufferedReader(FileReader(offsetFile)).use { reader ->
                reader.readLine()?.trim()?.toLong() ?: 0L
            }
        } catch (_: Exception) {
            0L
        }
    }

    private fun writeOffset(offsetFile: File, offset: Long) {
        try {
            offsetFile.parentFile?.let { if (!it.exists()) it.mkdirs() }
            BufferedWriter(FileWriter(offsetFile, false)).use { writer ->
                writer.write(offset.toString())
            }
        } catch (e: IOException) {
            Log.e(TAG, "オフセット書込失敗", e)
        }
    }

    private fun isSymlink(file: File): Boolean {
        return try {
            val stat = Os.lstat(file.absolutePath)
            OsConstants.S_ISLNK(stat.st_mode)
        } catch (_: ErrnoException) {
            false
        }
    }

    private fun getRelativePath(base: File, target: File): String {
        return base.toURI().relativize(target.toURI()).path
    }

    @Throws(IOException::class)
    private fun copyFile(src: File, dst: File) {
        FileInputStream(src).channel.use { input ->
            FileOutputStream(dst).channel.use { output ->
                output.transferFrom(input, 0, input.size())
            }
        }
    }
}
