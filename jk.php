<?php
/**
 * PHP File Manager
 * Single-file web-based file management system
 * For personal use only
 */

// Configuration
define('FM_PASSWORD', 'admin'); // Change this password!
define('FM_ROOT_PATH', $_SERVER['DOCUMENT_ROOT']); // Root directory to manage
define('FM_SHOW_HIDDEN', true); // Show hidden files
define('FM_MAX_UPLOAD_SIZE', '100M'); // Max upload file size

session_start();

// Authentication
if (!isset($_SESSION['fm_logged']) || $_SESSION['fm_logged'] !== true) {
    if (isset($_POST['fm_password'])) {
        if ($_POST['fm_password'] === FM_PASSWORD) {
            $_SESSION['fm_logged'] = true;
            header('Location: ' . $_SERVER['PHP_SELF']);
            exit;
        } else {
            $login_error = 'Invalid password!';
        }
    }
    
    if (!isset($_SESSION['fm_logged'])) {
        ?>
        <!DOCTYPE html>
        <html>
        <head>
            <title>File Manager - Login</title>
            <style>
                body { font-family: Arial, sans-serif; background: #f0f0f0; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
                .login-box { background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
                input[type="password"] { width: 250px; padding: 10px; border: 1px solid #ddd; border-radius: 4px; }
                button { padding: 10px 20px; background: #007bff; color: white; border: none; border-radius: 4px; cursor: pointer; margin-top: 10px; }
                button:hover { background: #0056b3; }
                .error { color: red; margin-bottom: 10px; }
            </style>
        </head>
        <body>
            <div class="login-box">
                <h2>File Manager Login</h2>
                <?php if (isset($login_error)) echo "<p class='error'>$login_error</p>"; ?>
                <form method="post">
                    <input type="password" name="fm_password" placeholder="Enter password" required>
                    <button type="submit">Login</button>
                </form>
            </div>
        </body>
        </html>
        <?php
        exit;
    }
}

// Logout
if (isset($_GET['logout'])) {
    session_destroy();
    header('Location: ' . $_SERVER['PHP_SELF']);
    exit;
}

// Get current path
$path = FM_ROOT_PATH;
if (isset($_GET['path'])) {
    $path = realpath(FM_ROOT_PATH . '/' . $_GET['path']);
    if ($path === false || strpos($path, FM_ROOT_PATH) !== 0) {
        $path = FM_ROOT_PATH;
    }
}

// Handle file operations
$message = '';

// Upload file
if (isset($_FILES['upload_file'])) {
    $target = $path . '/' . basename($_FILES['upload_file']['name']);
    if (move_uploaded_file($_FILES['upload_file']['tmp_name'], $target)) {
        $message = 'File uploaded successfully!';
    } else {
        $message = 'Upload failed!';
    }
}

// Create folder
if (isset($_POST['create_folder'])) {
    $new_folder = $path . '/' . $_POST['folder_name'];
    if (mkdir($new_folder, 0755)) {
        $message = 'Folder created successfully!';
    } else {
        $message = 'Failed to create folder!';
    }
}

// Create file
if (isset($_POST['create_file'])) {
    $new_file = $path . '/' . $_POST['file_name'];
    if (file_put_contents($new_file, '') !== false) {
        $message = 'File created successfully!';
    } else {
        $message = 'Failed to create file!';
    }
}

// Delete file/folder
if (isset($_GET['delete'])) {
    $delete_path = realpath($path . '/' . $_GET['delete']);
    if ($delete_path && strpos($delete_path, FM_ROOT_PATH) === 0) {
        if (is_dir($delete_path)) {
            function deleteDir($dir) {
                $files = array_diff(scandir($dir), ['.', '..']);
                foreach ($files as $file) {
                    $filePath = $dir . '/' . $file;
                    is_dir($filePath) ? deleteDir($filePath) : unlink($filePath);
                }
                return rmdir($dir);
            }
            if (deleteDir($delete_path)) {
                $message = 'Folder deleted successfully!';
            }
        } else {
            if (unlink($delete_path)) {
                $message = 'File deleted successfully!';
            }
        }
    }
}

// Rename
if (isset($_POST['rename_from']) && isset($_POST['rename_to'])) {
    $old_name = $path . '/' . $_POST['rename_from'];
    $new_name = $path . '/' . $_POST['rename_to'];
    if (rename($old_name, $new_name)) {
        $message = 'Renamed successfully!';
    } else {
        $message = 'Rename failed!';
    }
}

// Save file
if (isset($_POST['save_file'])) {
    $file_path = $path . '/' . $_POST['file_path'];
    if (file_put_contents($file_path, $_POST['file_content']) !== false) {
        $message = 'File saved successfully!';
    } else {
        $message = 'Failed to save file!';
    }
}

// Download file
if (isset($_GET['download'])) {
    $download_path = realpath($path . '/' . $_GET['download']);
    if ($download_path && is_file($download_path)) {
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . basename($download_path) . '"');
        header('Content-Length: ' . filesize($download_path));
        readfile($download_path);
        exit;
    }
}

// Edit file
if (isset($_GET['edit'])) {
    $edit_file = realpath($path . '/' . $_GET['edit']);
    if ($edit_file && is_file($edit_file)) {
        $file_content = file_get_contents($edit_file);
        ?>
        <!DOCTYPE html>
        <html>
        <head>
            <title>Edit File - <?php echo basename($edit_file); ?></title>
            <style>
                body { font-family: Arial, sans-serif; margin: 20px; }
                textarea { width: 100%; height: 500px; font-family: monospace; padding: 10px; }
                .toolbar { margin-bottom: 10px; }
                button { padding: 8px 15px; background: #007bff; color: white; border: none; cursor: pointer; margin-right: 5px; }
                button:hover { background: #0056b3; }
                .back-btn { background: #6c757d; }
                .back-btn:hover { background: #5a6268; }
            </style>
        </head>
        <body>
            <h2>Editing: <?php echo basename($edit_file); ?></h2>
            <form method="post" action="?path=<?php echo urlencode(str_replace(FM_ROOT_PATH . '/', '', $path)); ?>">
                <div class="toolbar">
                    <button type="submit">Save</button>
                    <button type="button" class="back-btn" onclick="history.back()">Cancel</button>
                </div>
                <textarea name="file_content"><?php echo htmlspecialchars($file_content); ?></textarea>
                <input type="hidden" name="file_path" value="<?php echo basename($edit_file); ?>">
                <input type="hidden" name="save_file" value="1">
            </form>
        </body>
        </html>
        <?php
        exit;
    }
}

// Get directory contents
$items = [];
if ($handle = opendir($path)) {
    while (($entry = readdir($handle)) !== false) {
        if ($entry === '.' || (!FM_SHOW_HIDDEN && $entry[0] === '.' && $entry !== '..')) {
            continue;
        }
        $full_path = $path . '/' . $entry;
        $items[] = [
            'name' => $entry,
            'is_dir' => is_dir($full_path),
            'size' => is_file($full_path) ? filesize($full_path) : 0,
            'modified' => filemtime($full_path),
            'perms' => substr(sprintf('%o', fileperms($full_path)), -4)
        ];
    }
    closedir($handle);
}

// Sort items (folders first)
usort($items, function($a, $b) {
    if ($a['is_dir'] === $b['is_dir']) {
        return strcasecmp($a['name'], $b['name']);
    }
    return $a['is_dir'] ? -1 : 1;
});

function formatSize($bytes) {
    $units = ['B', 'KB', 'MB', 'GB', 'TB'];
    $bytes = max($bytes, 0);
    $pow = floor(($bytes ? log($bytes) : 0) / log(1024));
    $pow = min($pow, count($units) - 1);
    $bytes /= (1 << (10 * $pow));
    return round($bytes, 2) . ' ' . $units[$pow];
}

$relative_path = str_replace(FM_ROOT_PATH, '', $path);
$breadcrumbs = explode('/', trim($relative_path, '/'));
?>

<!DOCTYPE html>
<html>
<head>
    <title>PHP File Manager</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #f5f5f5; }
        .header { background: #007bff; color: white; padding: 15px 20px; display: flex; justify-content: space-between; align-items: center; }
        .header h1 { font-size: 24px; }
        .logout-btn { background: #dc3545; padding: 8px 15px; color: white; text-decoration: none; border-radius: 4px; }
        .container { max-width: 1400px; margin: 20px auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .breadcrumb { padding: 10px 0; border-bottom: 1px solid #ddd; margin-bottom: 20px; }
        .breadcrumb a { color: #007bff; text-decoration: none; margin-right: 5px; }
        .breadcrumb a:hover { text-decoration: underline; }
        .toolbar { margin-bottom: 20px; display: flex; gap: 10px; flex-wrap: wrap; }
        .btn { padding: 8px 15px; background: #007bff; color: white; border: none; cursor: pointer; border-radius: 4px; text-decoration: none; display: inline-block; }
        .btn:hover { background: #0056b3; }
        .btn-success { background: #28a745; }
        .btn-success:hover { background: #218838; }
        table { width: 100%; border-collapse: collapse; }
        th, td { text-align: left; padding: 12px; border-bottom: 1px solid #ddd; }
        th { background: #f8f9fa; font-weight: 600; }
        tr:hover { background: #f8f9fa; }
        .icon { margin-right: 5px; }
        .actions a { margin-right: 10px; color: #007bff; text-decoration: none; }
        .actions a:hover { text-decoration: underline; }
        .delete { color: #dc3545; }
        .modal { display: none; position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0,0,0,0.5); z-index: 1000; }
        .modal-content { background: white; margin: 100px auto; padding: 20px; width: 90%; max-width: 500px; border-radius: 8px; }
        .modal-content h3 { margin-bottom: 15px; }
        .modal-content input { width: 100%; padding: 8px; margin-bottom: 10px; border: 1px solid #ddd; border-radius: 4px; }
        .close { float: right; font-size: 28px; font-weight: bold; cursor: pointer; }
        .message { padding: 10px; margin-bottom: 15px; border-radius: 4px; background: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
    </style>
</head>
<body>
    <div class="header">
        <h1>📁 PHP File Manager</h1>
        <a href="?logout=1" class="logout-btn">Logout</a>
    </div>

    <div class="container">
        <?php if ($message): ?>
            <div class="message"><?php echo htmlspecialchars($message); ?></div>
        <?php endif; ?>

        <div class="breadcrumb">
            <strong>Path:</strong>
            <a href="?path=">Root</a> /
            <?php
            $breadcrumb_path = '';
            foreach ($breadcrumbs as $crumb) {
                if ($crumb === '') continue;
                $breadcrumb_path .= $crumb . '/';
                echo '<a href="?path=' . urlencode(rtrim($breadcrumb_path, '/')) . '">' . htmlspecialchars($crumb) . '</a> / ';
            }
            ?>
        </div>

        <div class="toolbar">
            <button class="btn btn-success" onclick="showModal('uploadModal')">📤 Upload File</button>
            <button class="btn btn-success" onclick="showModal('folderModal')">📁 New Folder</button>
            <button class="btn btn-success" onclick="showModal('fileModal')">📄 New File</button>
        </div>

        <table>
            <thead>
                <tr>
                    <th>Name</th>
                    <th>Size</th>
                    <th>Modified</th>
                    <th>Permissions</th>
                    <th>Actions</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($items as $item): ?>
                    <tr>
                        <td>
                            <?php if ($item['is_dir']): ?>
                                <span class="icon">📁</span>
                                <?php if ($item['name'] === '..'): ?>
                                    <a href="?path=<?php echo urlencode(dirname($relative_path)); ?>">
                                        <?php echo htmlspecialchars($item['name']); ?>
                                    </a>
                                <?php else: ?>
                                    <a href="?path=<?php echo urlencode($relative_path . '/' . $item['name']); ?>">
                                        <?php echo htmlspecialchars($item['name']); ?>
                                    </a>
                                <?php endif; ?>
                            <?php else: ?>
                                <span class="icon">📄</span>
                                <?php echo htmlspecialchars($item['name']); ?>
                            <?php endif; ?>
                        </td>
                        <td><?php echo $item['is_dir'] ? '-' : formatSize($item['size']); ?></td>
                        <td><?php echo date('Y-m-d H:i:s', $item['modified']); ?></td>
                        <td><?php echo $item['perms']; ?></td>
                        <td class="actions">
                            <?php if ($item['name'] !== '..'): ?>
                                <?php if (!$item['is_dir']): ?>
                                    <a href="?path=<?php echo urlencode($relative_path); ?>&edit=<?php echo urlencode($item['name']); ?>">Edit</a>
                                    <a href="?path=<?php echo urlencode($relative_path); ?>&download=<?php echo urlencode($item['name']); ?>">Download</a>
                                <?php endif; ?>
                                <a href="#" onclick="renameItem('<?php echo htmlspecialchars($item['name'], ENT_QUOTES); ?>')">Rename</a>
                                <a href="?path=<?php echo urlencode($relative_path); ?>&delete=<?php echo urlencode($item['name']); ?>" 
                                   class="delete" 
                                   onclick="return confirm('Are you sure you want to delete this item?')">Delete</a>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>

    <!-- Upload Modal -->
    <div id="uploadModal" class="modal">
        <div class="modal-content">
            <span class="close" onclick="hideModal('uploadModal')">&times;</span>
            <h3>Upload File</h3>
            <form method="post" enctype="multipart/form-data">
                <input type="file" name="upload_file" required>
                <button type="submit" class="btn">Upload</button>
            </form>
        </div>
    </div>

    <!-- New Folder Modal -->
    <div id="folderModal" class="modal">
        <div class="modal-content">
            <span class="close" onclick="hideModal('folderModal')">&times;</span>
            <h3>Create New Folder</h3>
            <form method="post">
                <input type="text" name="folder_name" placeholder="Folder name" required>
                <input type="hidden" name="create_folder" value="1">
                <button type="submit" class="btn">Create</button>
            </form>
        </div>
    </div>

    <!-- New File Modal -->
    <div id="fileModal" class="modal">
        <div class="modal-content">
            <span class="close" onclick="hideModal('fileModal')">&times;</span>
            <h3>Create New File</h3>
            <form method="post">
                <input type="text" name="file_name" placeholder="File name" required>
                <input type="hidden" name="create_file" value="1">
                <button type="submit" class="btn">Create</button>
            </form>
        </div>
    </div>

    <!-- Rename Modal -->
    <div id="renameModal" class="modal">
        <div class="modal-content">
            <span class="close" onclick="hideModal('renameModal')">&times;</span>
            <h3>Rename Item</h3>
            <form method="post">
                <input type="hidden" name="rename_from" id="renameFrom">
                <input type="text" name="rename_to" id="renameTo" placeholder="New name" required>
                <button type="submit" class="btn">Rename</button>
            </form>
        </div>
    </div>

    <script>
        function showModal(id) {
            document.getElementById(id).style.display = 'block';
        }
        
        function hideModal(id) {
            document.getElementById(id).style.display = 'none';
        }
        
        function renameItem(name) {
            document.getElementById('renameFrom').value = name;
            document.getElementById('renameTo').value = name;
            showModal('renameModal');
        }
        
        window.onclick = function(event) {
            if (event.target.classList.contains('modal')) {
                event.target.style.display = 'none';
            }
        }
    </script>
</body>
</html>
