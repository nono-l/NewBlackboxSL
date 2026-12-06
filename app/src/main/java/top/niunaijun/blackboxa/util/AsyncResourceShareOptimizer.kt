package top.niunaijun.blackboxa.util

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
import java.util.concurrent.TimeUnit

object AsyncResourceShareOptimizer {
    private const val TAG = "AsyncResourceShare"

    private const val INDEX_FILE_NAME = ".share_index"
    private const val OFFSET_FILE_NAME = ".synced_offset"

    // アセットの拡張子に一致し、かつこのサイズ以上のファイルだけを共有する
    private const val MIN_SHARE_SIZE_BYTES = 64L * 1024L
    private const val SYNC_TIMEOUT_SECONDS = 30L
    private const val RECENTLY_MODIFIED_MS = 10L * 60L * 1000L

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

    // 共有対象にするアセットの拡張子（ここに無いものは共有しない）
    private val ASSET_EXTS = setOf(
        ".bundle", ".unity3d", ".assetbundle", ".pak", ".obb",
        ".acb", ".awb", ".usm", ".cpk", ".bank",
        ".mp4", ".webm", ".ogg", ".wav", ".mp3", ".m4a"
    )

    private val ioExecutor = Executors.newSingleThreadExecutor()

    fun interface OnReadyCallback {
        fun onReady()
    }

    /**
     * 共有リソースへのリンクを同期してから [callback] を呼ぶ。
     * 同期は収集処理と同じ単一スレッドで直列に行い（同時実行による競合を防ぐ）、
     * 完了を待ってから「呼び出し元のスレッド」で起動する。
     * 呼び出し元はバックグラウンドスレッドであること（メインスレッドで起動処理を走らせない）。
     */
    @JvmStatic
    fun prepareAndLaunch(
        userDataDir: File,
        sharedDataDir: File,
        callback: OnReadyCallback
    ) {
        val indexFile = File(sharedDataDir, INDEX_FILE_NAME)
        val offsetFile = File(userDataDir, OFFSET_FILE_NAME)

        if (indexFile.exists() && readOffset(offsetFile) < indexFile.length()) {
            try {
                ioExecutor.submit(Runnable {
                    syncIncrementalLinks(userDataDir, sharedDataDir, indexFile, offsetFile)
                }).get(SYNC_TIMEOUT_SECONDS, TimeUnit.SECONDS)
            } catch (e: Exception) {
                Log.e(TAG, "差分リンク同期に失敗", e)
            }
        }
        callback.onReady()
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

                if (relativePath.split('/').any { it == ".." }) continue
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
        // 直近に書き込まれたファイル（ダウンロード途中・アプリが使用中の可能性）は対象外
        if (System.currentTimeMillis() - file.lastModified() < RECENTLY_MODIFIED_MS) return false
        val name = file.name.lowercase(Locale.ROOT)
        if (name.endsWith(".bbx_bak")) return false
        for (ext in EXCLUDED_EXTS) {
            if (name.endsWith(ext)) return false
        }
        for (kw in EXCLUDED_KEYWORDS) {
            if (name.contains(kw)) return false
        }
        // 「大きいファイルなら何でも共有」はしない（セーブデータ等を巻き込むため）
        if (ASSET_EXTS.none { name.endsWith(it) }) return false
        return file.length() >= MIN_SHARE_SIZE_BYTES
    }

    private fun moveAndLink(userFile: File, sharedFile: File): Boolean {
        sharedFile.parentFile?.let { if (!it.exists()) it.mkdirs() }

        if (sharedFile.exists()) {
            // 中身が同一のときだけ自分のファイルを捨ててリンクに置き換える。
            // 違う場合（バージョン違い・ユーザー固有データ等）は共有せずそのまま残す。
            if (!sameContent(userFile, sharedFile)) return false
            val backup = File(userFile.parentFile, userFile.name + ".bbx_bak")
            if (!userFile.renameTo(backup)) return false
            return try {
                Os.symlink(sharedFile.absolutePath, userFile.absolutePath)
                backup.delete()
                true
            } catch (e: Exception) {
                Log.e(TAG, "リンク作成失敗: ${userFile.absolutePath}", e)
                backup.renameTo(userFile)
                false
            }
        }

        // 共有側へ移動（別ファイルシステムならコピー）
        val moved = userFile.renameTo(sharedFile)
        if (!moved) {
            try {
                copyFile(userFile, sharedFile)
            } catch (e: Exception) {
                Log.e(TAG, "共有コピー失敗: ${userFile.absolutePath}", e)
                sharedFile.delete()
                return false
            }
        }
        return try {
            if (!moved) userFile.delete()
            Os.symlink(sharedFile.absolutePath, userFile.absolutePath)
            true
        } catch (e: Exception) {
            // リンクに失敗したら元の場所へ戻し、アプリからファイルが消えないようにする
            Log.e(TAG, "共有移動失敗: ${userFile.absolutePath}", e)
            if (!userFile.exists()) {
                if (moved) {
                    sharedFile.renameTo(userFile)
                } else {
                    try { copyFile(sharedFile, userFile) } catch (_: Exception) { }
                    sharedFile.delete()
                }
            }
            false
        }
    }

    private fun sameContent(a: File, b: File): Boolean {
        if (a.length() != b.length()) return false
        return try {
            FileInputStream(a).use { ia ->
                FileInputStream(b).use { ib ->
                    contentEquals(ia, ib)
                }
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun contentEquals(ia: java.io.InputStream, ib: java.io.InputStream): Boolean {
        val bufA = ByteArray(65536)
        val bufB = ByteArray(65536)
        while (true) {
            val na = ia.readNBytesCompat(bufA)
            val nb = ib.readNBytesCompat(bufB)
            if (na != nb) return false
            if (na == 0) return true
            for (i in 0 until na) {
                if (bufA[i] != bufB[i]) return false
            }
        }
    }

    private fun java.io.InputStream.readNBytesCompat(buf: ByteArray): Int {
        var total = 0
        while (total < buf.size) {
            val n = read(buf, total, buf.size - total)
            if (n < 0) break
            total += n
        }
        return total
    }

    /**
     * クローン側にファイルが無いときだけリンクを作る。
     * 既にファイルがある場合は、共有ファイルと中身が同じときだけリンクに置き換え、
     * 違うとき（そのクローン固有のデータ）はそのまま残す。
     */
    private fun ensureSymlink(sharedFile: File, userFile: File) {
        try {
            if (isSymlink(userFile)) {
                // 既にリンク（共有済み、またはアプリ自身が作ったもの）なら触らない
                return
            }
            if (userFile.exists()) {
                if (!userFile.isFile || !sameContent(userFile, sharedFile)) return
                val backup = File(userFile.parentFile, userFile.name + ".bbx_bak")
                if (!userFile.renameTo(backup)) return
                try {
                    Os.symlink(sharedFile.absolutePath, userFile.absolutePath)
                    backup.delete()
                } catch (e: Exception) {
                    backup.renameTo(userFile)
                    throw e
                }
                return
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
