namespace ClashNext.Windows;

internal static class LocalFile
{
    internal static string? PathError(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            path.AsSpan(2).Contains(':') || new DriveInfo(path).DriveType is not (DriveType.Fixed or DriveType.Removable))
            return "请选择本机磁盘上的文件或文件夹。";
        for (var directory = new DirectoryInfo(Path.GetDirectoryName(path)!); directory != null; directory = directory.Parent)
            if ((directory.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Offline)) != 0)
                return "请选择本机目录，不使用链接或云端占位文件。";
        return null;
    }

    internal static FileStream CreateNew(string path) => new(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
    internal static bool AlreadyExists(IOException error) => (error.HResult & 0xffff) is 80 or 183;
}
