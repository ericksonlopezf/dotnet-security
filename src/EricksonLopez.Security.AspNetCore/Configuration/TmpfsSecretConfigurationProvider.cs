// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Security.AspNetCore.Configuration;

using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using Microsoft.Extensions.Configuration;

/// <summary>
/// Loads and hot-reloads Docker/Kubernetes CSI RAM-backed tmpfs secret files into <see cref="IConfiguration"/>,
/// mapping <c>__</c> in filenames to <c>:</c> configuration keys, ignoring hidden dotfiles, rejecting external symlinks
/// (<see cref="FileAttributes.ReparsePoint"/>) escaping the root secret directory, enforcing <see cref="TmpfsSecretOptions.MaxSecretFileSizeBytes"/>,
/// trimming a single trailing newline, and coalescing atomic symlink swaps via a debounced <see cref="Timer"/>.
/// </summary>
public sealed class TmpfsSecretConfigurationProvider : ConfigurationProvider, IDisposable
{
    private static readonly StringComparison PathComparison =
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    private readonly TmpfsSecretOptions _options;
    private readonly FileSystemWatcher? _watcher;
    private readonly Timer? _debounceTimer;
    private volatile bool _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="TmpfsSecretConfigurationProvider"/> class.
    /// </summary>
    /// <param name="options">The tmpfs secret options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <see langword="null"/>.</exception>
    public TmpfsSecretConfigurationProvider(TmpfsSecretOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));

        if (_options.ReloadOnChange &&
            !string.IsNullOrWhiteSpace(_options.DirectoryPath) &&
            Directory.Exists(_options.DirectoryPath))
        {
            _debounceTimer = new Timer(OnDebouncedReload, null, Timeout.Infinite, Timeout.Infinite);
            _watcher = new FileSystemWatcher(_options.DirectoryPath)
            {
                IncludeSubdirectories = false,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime,
                EnableRaisingEvents = true
            };
            _watcher.Changed += OnDirectoryChanged;
            _watcher.Created += OnDirectoryChanged;
            _watcher.Deleted += OnDirectoryChanged;
            _watcher.Renamed += OnDirectoryChanged;
        }
    }

    /// <summary>
    /// Loads all non-hidden secret files from <see cref="TmpfsSecretOptions.DirectoryPath"/>, mapping <c>__</c>
    /// in filenames to <c>:</c> configuration keys and enforcing symlink root confinement and size limits.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// <see cref="TmpfsSecretOptions.MaxSecretFileSizeBytes"/> is not positive, a secret symlink is dangling or escapes the root directory,
    /// or a secret file exceeds <see cref="TmpfsSecretOptions.MaxSecretFileSizeBytes"/>.
    /// </exception>
    public override void Load()
    {
        if (_options.MaxSecretFileSizeBytes <= 0)
        {
            throw new InvalidOperationException("TmpfsSecretOptions.MaxSecretFileSizeBytes must be greater than zero.");
        }

        if (string.IsNullOrWhiteSpace(_options.DirectoryPath) || !Directory.Exists(_options.DirectoryPath))
        {
            return;
        }

        var fullRoot = Path.GetFullPath(_options.DirectoryPath);
        var rootDirInfo = new DirectoryInfo(fullRoot);
        if ((rootDirInfo.Attributes & FileAttributes.ReparsePoint) != 0 || rootDirInfo.LinkTarget is not null)
        {
            var resolvedRoot = rootDirInfo.ResolveLinkTarget(returnFinalTarget: true);
            if (resolvedRoot is not null && resolvedRoot.Exists)
            {
                fullRoot = Path.GetFullPath(resolvedRoot.FullName);
            }
        }

        var canonicalRootPrefix = Path.TrimEndingDirectorySeparator(fullRoot) + Path.DirectorySeparatorChar;
        int maxBytes = _options.MaxSecretFileSizeBytes;

        var data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var filePath in Directory.EnumerateFiles(_options.DirectoryPath))
        {
            var fileName = Path.GetFileName(filePath);
            if (string.IsNullOrWhiteSpace(fileName) || fileName.StartsWith('.'))
            {
                continue;
            }

            var fileInfo = new FileInfo(filePath);
            FileInfo targetFileInfo = fileInfo;

            if ((fileInfo.Attributes & FileAttributes.ReparsePoint) != 0 || fileInfo.LinkTarget is not null)
            {
                var resolvedTarget = fileInfo.ResolveLinkTarget(returnFinalTarget: true);
                if (resolvedTarget is null || !resolvedTarget.Exists)
                {
                    throw new InvalidOperationException(
                        $"Secret entry '{fileName}' is an unresolvable or dangling symbolic link.");
                }

                var canonicalTargetPath = Path.GetFullPath(resolvedTarget.FullName);
                if (!canonicalTargetPath.StartsWith(canonicalRootPrefix, PathComparison))
                {
                    throw new InvalidOperationException(
                        $"Secret symbolic link '{fileName}' resolves outside the root secret directory and was rejected fail-closed.");
                }

                targetFileInfo = new FileInfo(canonicalTargetPath);
            }
            else
            {
                var canonicalEntryPath = Path.GetFullPath(fileInfo.FullName);
                if (!canonicalEntryPath.StartsWith(canonicalRootPrefix, PathComparison))
                {
                    throw new InvalidOperationException(
                        $"Secret file '{fileName}' escapes the root secret directory and was rejected fail-closed.");
                }
            }

            if (targetFileInfo.Length > maxBytes)
            {
                throw new InvalidOperationException(
                    $"Secret file '{fileName}' ({targetFileInfo.Length} bytes) exceeds MaxSecretFileSizeBytes ({maxBytes} bytes).");
            }

            var rawValue = ReadBoundedUtf8File(targetFileInfo.FullName, fileName, maxBytes);
            var key = fileName.Replace("__", ":", StringComparison.Ordinal);
            data[key] = TrimSingleTrailingNewline(rawValue);
        }

        Data = data;
    }

    /// <summary>
    /// Stops file-system watching and disposes the underlying <see cref="FileSystemWatcher"/> and debounce <see cref="Timer"/>.
    /// </summary>
    /// <remarks>
    /// Calling this method multiple times is safe and idempotent.
    /// </remarks>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _watcher?.Dispose();
        _debounceTimer?.Dispose();
    }

    private static string ReadBoundedUtf8File(string fullPath, string fileName, int maxBytes)
    {
        using var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        if (stream.Length > maxBytes)
        {
            throw new InvalidOperationException(
                $"Secret file '{fileName}' ({stream.Length} bytes) exceeds MaxSecretFileSizeBytes ({maxBytes} bytes).");
        }

        var rented = ArrayPool<byte>.Shared.Rent(maxBytes + 1);
        try
        {
            int totalRead = 0;
            while (totalRead <= maxBytes)
            {
                int read = stream.Read(rented, totalRead, (maxBytes + 1) - totalRead);
                if (read == 0)
                {
                    break;
                }

                totalRead += read;
            }

            if (totalRead > maxBytes)
            {
                throw new InvalidOperationException(
                    $"Secret file '{fileName}' exceeds MaxSecretFileSizeBytes ({maxBytes} bytes).");
            }

            // Strip UTF-8 BOM if present
            int offset = (totalRead >= 3 && rented[0] == 0xEF && rented[1] == 0xBB && rented[2] == 0xBF) ? 3 : 0;
            return Encoding.UTF8.GetString(rented, offset, totalRead - offset);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented, clearArray: true);
        }
    }

    private static string TrimSingleTrailingNewline(string value)
    {
        if (value.EndsWith("\r\n", StringComparison.Ordinal))
        {
            return value[..^2];
        }

        if (value.EndsWith('\n') || value.EndsWith('\r'))
        {
            return value[..^1];
        }

        return value;
    }

    private void OnDirectoryChanged(object sender, FileSystemEventArgs e)
    {
        if (_disposed || _debounceTimer is null)
        {
            return;
        }

        var delayMs = Math.Max(1, (int)_options.ReloadDebounce.TotalMilliseconds);
        try
        {
            _debounceTimer.Change(delayMs, Timeout.Infinite);
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private void OnDebouncedReload(object? state)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            Load();
            OnReload();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            // Transient file replacement, atomic Kubernetes ..data symlink swap, or rejected file during hot reload;
            // retain last known valid configuration snapshot without crashing the background Timer thread.
        }
    }
}
