<?php
/**
 * lab_single_file.php
 *
 * Modo: cambiar $MODE a 'vuln' para ver la versión vulnerable,
 *       o a 'safe' para la versión corregida.
 *
 * ADVERTENCIA: el modo 'vuln' es inseguro a propósito. SOLO en entornos
 * de laboratorio aislados y con autorización.
 */

$MODE = 'vuln'; // 'vuln' o 'safe'  <-- cambia aquí

// Rutas y setup
define('DATA_DIR', __DIR__ . '/data');
define('UPLOADS_DIR', __DIR__ . '/uploads');
define('PAGES_DIR', __DIR__ . '/pages');

if (!is_dir(DATA_DIR)) mkdir(DATA_DIR, 0777, true);
if (!is_dir(UPLOADS_DIR)) mkdir(UPLOADS_DIR, 0777, true);
if (!is_dir(PAGES_DIR)) mkdir(PAGES_DIR, 0777, true);

// Inicializa una DB SQLite ligera para el ejemplo (autocontenida)
$dbfile = DATA_DIR . '/lab.sqlite';
$init_db = !file_exists($dbfile);
$pdo = new PDO('sqlite:' . $dbfile);
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

if ($init_db) {
    // Tabla posts (ejemplo)
    $pdo->exec("CREATE TABLE posts (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, content TEXT)");
    $pdo->exec("INSERT INTO posts (title, content) VALUES ('Hello World', 'Contenido de ejemplo'), ('About', 'Página About')");
}

// helpers
function h($s) { return htmlspecialchars($s, ENT_QUOTES, 'UTF-8'); }
function ensure_dir($d) { if (!is_dir($d)) mkdir($d, 0777, true); }

/*
  RUTAS / ACCIONES:
  - index (por defecto): search q (SQLi demo)
  - view: muestra post + comentarios (XSS demo)
  - upload: subir fichero (inseguro demo)
  - include: incluir page (LFI demo)
*/

// Obten acción
$action = $_GET['action'] ?? 'index';

if ($MODE === 'vuln') {
    // -----------------------
    // MODO VULNERABLE (intencional)
    // -----------------------
    // WARNING: inseguro a proposito
    if ($action === 'index') {
        // búsqueda vulnerable: concatenación directa -> SQLi
        $q = $_GET['q'] ?? '';
        $results = [];
        if ($q !== '') {
            // VULNERABLE: construcción de query por concatenación
            $sql = "SELECT id, title FROM posts WHERE title LIKE '%$q%'";
            $stmt = $pdo->query($sql);
            $results = $stmt->fetchAll(PDO::FETCH_ASSOC);
        }
        ?>
        <!doctype html><html><head><meta charset="utf-8"><title>Search (vuln)</title></head><body>
        <h1>Search (vuln)</h1>
        <form method="get">
            <input type="hidden" name="action" value="index">
            <input name="q" value="<?php echo h($q); ?>">
            <button>Search</button>
        </form>
        <ul>
            <?php foreach ($results as $r): ?>
                <li><a href="?action=view&id=<?php echo $r['id']; ?>"><?php echo $r['title']; ?></a></li>
            <?php endforeach; ?>
        </ul>
        <hr>
        <a href="?action=upload">Upload (vuln)</a> |
        <a href="?action=include&page=home">Include (vuln)</a>
        </body></html>
        <?php
        exit;
    }

    if ($action === 'view') {
        $id = $_GET['id'] ?? 0;
        // VULNERABLE: consulta con concatenación (SQLi) y salida sin escape (XSS)
        $sql = "SELECT id, title, content FROM posts WHERE id = $id";
        $stmt = $pdo->query($sql);
        $post = $stmt->fetch(PDO::FETCH_ASSOC);
        // Comentarios se guardan en fichero sin sanitizar (almacenado)
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            $author = $_POST['author'] ?? '';
            $comment = $_POST['comment'] ?? '';
            file_put_contents(DATA_DIR . "/comments_{$id}.txt", $author . "||" . $comment . PHP_EOL, FILE_APPEND);
            header("Location: ?action=view&id=$id");
            exit;
        }
        // Leer comentarios
        $comments = [];
        $path = DATA_DIR . "/comments_{$id}.txt";
        if (file_exists($path)) {
            $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            foreach ($lines as $line) {
                list($a,$c) = explode("||", $line, 2) + ['', ''];
                $comments[] = ['author' => $a, 'comment' => $c];
            }
        }
        ?>
        <!doctype html><html><head><meta charset="utf-8"><title><?php echo $post['title']; ?></title></head><body>
        <h1><?php echo $post['title']; // VULNERABLE: no escape ?></h1>
        <div><?php echo $post['content']; // VULNERABLE: no escape ?></div>

        <h2>Comment (vuln)</h2>
        <form method="post">
            Name: <input name="author"><br>
            Comment: <textarea name="comment"></textarea><br>
            <button>Send</button>
        </form>

        <h3>Comments</h3>
        <ul>
        <?php foreach ($comments as $c): ?>
            <!-- VULNERABLE: salida sin escape -->
            <li><strong><?php echo $c['author']; ?></strong>: <?php echo $c['comment']; ?></li>
        <?php endforeach; ?>
        </ul>
        <hr>
        <a href="?action=index">Back</a>
        </body></html>
        <?php
        exit;
    }

    if ($action === 'upload') {
        // Subida insegura: sin validación de extensión/MIME, se mantiene nombre
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['f'])) {
            ensure_dir(UPLOADS_DIR);
            $filename = basename($_FILES['f']['name']); // original name kept (risky)
            $target = UPLOADS_DIR . '/' . $filename;
            move_uploaded_file($_FILES['f']['tmp_name'], $target);
            $msg = "Uploaded to $target";
        }
        ?>
        <!doctype html><html><head><meta charset="utf-8"><title>Upload (vuln)</title></head><body>
        <h1>Upload (vuln)</h1>
        <?php if (!empty($msg)) echo "<p>".h($msg)."</p>"; ?>
        <form method="post" enctype="multipart/form-data">
            <input type="file" name="f">
            <button>Upload</button>
        </form>
        <p>Uploads dir: <?php echo h(UPLOADS_DIR); ?></p>
        <hr><a href="?action=index">Back</a>
        </body></html>
        <?php
        exit;
    }

    if ($action === 'include') {
        // Inclusión dinámica vulnerable a LFI / path traversal
        $page = $_GET['page'] ?? 'home';
        // VULNERABLE: incluye cualquier fichero bajo pages/ basado en input
        $path = PAGES_DIR . "/$page.php";
        ?>
        <!doctype html><html><head><meta charset="utf-8"><title>Include (vuln)</title></head><body>
        <h1>Include (vuln)</h1>
        <form method="get">
            <input type="hidden" name="action" value="include">
            Page: <input name="page" value="<?php echo h($page); ?>">
            <button>Include</button>
        </form>
        <hr>
        <div style="border:1px solid #ccc;padding:8px;">
            <?php
            if (file_exists($path)) {
                include $path; // VULNERABLE: inclusion based on user-supplied filename
            } else {
                echo "<em>File not found: ".h($path)."</em>";
            }
            ?>
        </div>
        <hr><a href="?action=index">Back</a>
        </body></html>
        <?php
        exit;
    }
} else {
    // -----------------------
    // MODO CORREGIDO ("safe")
    // -----------------------
    if ($action === 'index') {
        // Safe search: prepared statements to avoid SQLi
        $q = $_GET['q'] ?? '';
        $results = [];
        if ($q !== '') {
            $stmt = $pdo->prepare("SELECT id, title FROM posts WHERE title LIKE :q");
            $stmt->execute([':q' => "%$q%"]);
            $results = $stmt->fetchAll(PDO::FETCH_ASSOC);
        }
        ?>
        <!doctype html><html><head><meta charset="utf-8"><title>Search (safe)</title></head><body>
        <h1>Search (safe)</h1>
        <form method="get">
            <input type="hidden" name="action" value="index">
            <input name="q" value="<?php echo h($q); ?>">
            <button>Search</button>
        </form>
        <ul>
            <?php foreach ($results as $r): ?>
                <li><a href="?action=view&id=<?php echo $r['id']; ?>"><?php echo h($r['title']); ?></a></li>
            <?php endforeach; ?>
        </ul>
        <hr>
        <a href="?action=upload">Upload (safe)</a> |
        <a href="?action=include&page=home">Include (safe)</a>
        </body></html>
        <?php
        exit;
    }

    if ($action === 'view') {
        // Safe view: use intval, prepared statements, escape on output.
        $id = intval($_GET['id'] ?? 0);
        $stmt = $pdo->prepare("SELECT id, title, content FROM posts WHERE id = ?");
        $stmt->execute([$id]);
        $post = $stmt->fetch(PDO::FETCH_ASSOC);
        // Comentarios: guardamos en DB (evitar fichero plano) o validamos y escapamos al mostrar
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            $author = substr($_POST['author'] ?? '', 0, 100);
            $comment = substr($_POST['comment'] ?? '', 0, 2000);
            // Ejemplo simple: guardado en fichero pero escapamos al mostrar
            file_put_contents(DATA_DIR . "/comments_{$id}.txt", json_encode(['a'=>$author,'c'=>$comment]) . PHP_EOL, FILE_APPEND | LOCK_EX);
            header("Location: ?action=view&id=$id");
            exit;
        }
        // Leer comentarios
        $comments = [];
        $path = DATA_DIR . "/comments_{$id}.txt";
        if (file_exists($path)) {
            $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            foreach ($lines as $line) {
                $obj = json_decode($line, true);
                if (is_array($obj)) $comments[] = $obj;
            }
        }
        ?>
        <!doctype html><html><head><meta charset="utf-8"><title><?php echo h($post['title'] ?? ''); ?></title></head><body>
        <h1><?php echo h($post['title'] ?? ''); ?></h1>
        <div><?php echo nl2br(h($post['content'] ?? '')); ?></div>

        <h2>Comment (safe)</h2>
        <form method="post">
            Name: <input name="author"><br>
            Comment: <textarea name="comment"></textarea><br>
            <button>Send</button>
        </form>

        <h3>Comments</h3>
        <ul>
        <?php foreach ($comments as $c): ?>
            <li><strong><?php echo h($c['a']); ?></strong>: <?php echo nl2br(h($c['c'])); ?></li>
        <?php endforeach; ?>
        </ul>
        <hr>
        <a href="?action=index">Back</a>
        </body></html>
        <?php
        exit;
    }

    if ($action === 'upload') {
        // Safe upload: validar extensión y MIME, renombrar fichero, no permitir ejecución
        $msg = '';
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['f'])) {
            ensure_dir(UPLOADS_DIR);
            $allowed_ext = ['jpg','jpeg','png','gif','pdf','txt'];
            $tmp = $_FILES['f']['tmp_name'];
            $orig = $_FILES['f']['name'];
            $ext = strtolower(pathinfo($orig, PATHINFO_EXTENSION));
            // Validate extension
            if (!in_array($ext, $allowed_ext)) {
                $msg = "Tipo de fichero no permitido.";
            } else {
                // Validate MIME type server-side
                $finfo = new finfo(FILEINFO_MIME_TYPE);
                $mime = $finfo->file($tmp);
                $allowed_mimes = [
                    'jpg' => 'image/jpeg',
                    'jpeg' => 'image/jpeg',
                    'png' => 'image/png',
                    'gif' => 'image/gif',
                    'pdf' => 'application/pdf',
                    'txt' => 'text/plain'
                ];
                if (!isset($allowed_mimes[$ext]) || strpos($mime, $allowed_mimes[$ext]) !== 0) {
                    $msg = "Tipo MIME no coincide.";
                } else {
                    // Renombrar con hash, evitar extensiones ejecutables
                    $newname = bin2hex(random_bytes(8)) . '.' . $ext;
                    $target = UPLOADS_DIR . '/' . $newname;
                    if (move_uploaded_file($tmp, $target)) {
                        // (opcional) chmod to non-executable
                        @chmod($target, 0644);
                        $msg = "Fichero subido OK: " . h($newname);
                    } else {
                        $msg = "Error al mover fichero.";
                    }
                }
            }
        }
        ?>
        <!doctype html><html><head><meta charset="utf-8"><title>Upload (safe)</title></head><body>
        <h1>Upload (safe)</h1>
        <?php if ($msg) echo "<p>".h($msg)."</p>"; ?>
        <form method="post" enctype="multipart/form-data">
            <input type="file" name="f">
            <button>Upload</button>
        </form>
        <p>Only images/pdf/txt allowed. Files are renamed.</p>
        <hr><a href="?action=index">Back</a>
        </body></html>
        <?php
        exit;
    }

    if ($action === 'include') {
        // Safe include: whitelist de páginas válidas
        $allowed_pages = ['home','about','contact'];
        $page = $_GET['page'] ?? 'home';
        if (!in_array($page, $allowed_pages)) $page = 'home';
        $path = PAGES_DIR . "/$page.php";
        // crear páginas de ejemplo si no existen
        foreach ($allowed_pages as $p) {
            $pp = PAGES_DIR . "/$p.php";
            if (!file_exists($pp)) file_put_contents($pp, "<p>Contenido seguro de la página ".h($p)."</p>");
        }
        ?>
        <!doctype html><html><head><meta charset="utf-8"><title>Include (safe)</title></head><body>
        <h1>Include (safe)</h1>
        <form method="get">
            <input type="hidden" name="action" value="include">
            Page:
            <select name="page">
                <?php foreach ($allowed_pages as $p): ?>
                    <option value="<?php echo h($p); ?>" <?php if ($p === $page) echo 'selected'; ?>><?php echo h($p); ?></option>
                <?php endforeach; ?>
            </select>
            <button>Include</button>
        </form>
        <hr>
        <div style="border:1px solid #ccc;padding:8px;">
            <?php include $path; ?>
        </div>
        <hr><a href="?action=index">Back</a>
        </body></html>
        <?php
        exit;
    }
}

// Fallback
echo "Acción desconocida.";
