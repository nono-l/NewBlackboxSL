package top.niunaijun.blackboxa.view.apps

import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import java.io.File
import java.util.Locale
import top.niunaijun.blackbox.BlackBoxCore

class SharedResourcesActivity : AppCompatActivity() {

    private lateinit var packageNameTarget: String
    private lateinit var summaryText: TextView
    private lateinit var listContainer: LinearLayout

    companion object {
        private const val EXTRA_PACKAGE_NAME = "extra_package_name"

        @JvmStatic
        fun start(context: Context, packageName: String) {
            val intent = Intent(context, SharedResourcesActivity::class.java).apply {
                putExtra(EXTRA_PACKAGE_NAME, packageName)
            }
            context.startActivity(intent)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        packageNameTarget = intent.getStringExtra(EXTRA_PACKAGE_NAME).orEmpty()
        if (packageNameTarget.isEmpty()) {
            finish()
            return
        }

        title = "共有リソース: $packageNameTarget"

        val rootLayout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 32, 32, 32)
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        }

        summaryText = TextView(this).apply {
            textSize = 14f
            setTypeface(typeface, Typeface.BOLD)
            setPadding(0, 0, 0, 20)
        }
        rootLayout.addView(summaryText)

        val buttonRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, 0, 0, 24)
        }

        val reloadButton = Button(this).apply {
            text = "再読み込み"
            setOnClickListener { loadResources() }
        }

        val clearButton = Button(this).apply {
            text = "共有リソースを削除"
            setTextColor(Color.RED)
            setOnClickListener { confirmClearSharedResources() }
        }

        buttonRow.addView(reloadButton)
        buttonRow.addView(clearButton)
        rootLayout.addView(buttonRow)

        val scrollView = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
        }

        listContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        scrollView.addView(listContainer)
        rootLayout.addView(scrollView)

        setContentView(rootLayout)
        loadResources()
    }

    private fun getSharedDir(): File {
        val ctx = BlackBoxCore.getContext()
        val baseDir = ctx.filesDir.parentFile ?: ctx.filesDir
        return File(baseDir, "virtual_shared/$packageNameTarget")
    }

    private fun loadResources() {
        listContainer.removeAllViews()
        val sharedDir = getSharedDir()

        if (!sharedDir.exists()) {
            summaryText.text = "共有フォルダはまだ作成されていません（合計: 0 B）"
            addEmptyMessage("共有対象の大容量リソースが収集されるとここに表示されます。")
            return
        }

        val files = mutableListOf<File>()
        collectFiles(sharedDir, files)

        val resourceFiles = files.filter { !it.name.startsWith(".") }
        val totalBytes = resourceFiles.sumOf { it.length() }

        summaryText.text = "共有ファイル数: ${resourceFiles.size}件 / 合計: ${formatSize(totalBytes)}"

        if (resourceFiles.isEmpty()) {
            addEmptyMessage("共有中のリソースファイルはありません。")
            return
        }

        resourceFiles.sortedByDescending { it.length() }.forEach { file ->
            val relPath = sharedDir.toURI().relativize(file.toURI()).path
            val itemView = TextView(this).apply {
                text = "${formatSize(file.length())}  -  $relPath"
                textSize = 12f
                setPadding(12, 16, 12, 16)
            }
            listContainer.addView(itemView)
        }
    }

    private fun addEmptyMessage(msg: String) {
        val tv = TextView(this).apply {
            text = msg
            textSize = 13f
            gravity = Gravity.CENTER
            setPadding(16, 48, 16, 48)
        }
        listContainer.addView(tv)
    }

    private fun collectFiles(dir: File, out: MutableList<File>) {
        val children = dir.listFiles() ?: return
        for (child in children) {
            if (child.isDirectory) {
                collectFiles(child, out)
            } else {
                out.add(child)
            }
        }
    }

    private fun confirmClearSharedResources() {
        AlertDialog.Builder(this)
            .setTitle("共有リソースを削除")
            .setMessage("$packageNameTarget の全クローンが参照している共有ファイルを削除します。\n" +
                    "起動中のクローンが異常終了したり、次回起動時にリソースの再ダウンロードが必要になる場合があります。\n\n削除してよろしいですか？")
            .setPositiveButton("削除") { _, _ -> clearSharedResources() }
            .setNegativeButton("キャンセル", null)
            .show()
    }

    private fun clearSharedResources() {
        val sharedDir = getSharedDir()
        if (sharedDir.exists()) {
            sharedDir.deleteRecursively()
        }
        Toast.makeText(this, "共有リソースを削除しました", Toast.LENGTH_SHORT).show()
        loadResources()
    }

    private fun formatSize(bytes: Long): String {
        if (bytes < 1024) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024) return String.format(Locale.US, "%.1f MB", mb)
        val gb = mb / 1024.0
        return String.format(Locale.US, "%.2f GB", gb)
    }
}
