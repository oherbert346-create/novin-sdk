using System.ComponentModel;
using System.IO;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

#if NETSTANDARD2_0
namespace System.Runtime.CompilerServices
{
    [EditorBrowsable(EditorBrowsableState.Never)]
    internal static class IsExternalInit
    {
    }
}
#endif

namespace Novin.Sdk
{
internal static class NetCompat
{
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    public static bool FixedTimeEquals(byte[] left, byte[] right)
    {
#if NETSTANDARD2_0
        if (left is null || right is null || left.Length != right.Length)
            return false;

        int diff = 0;
        for (int i = 0; i < left.Length; i++)
        {
            diff |= left[i] ^ right[i];
        }
        return diff == 0;
#else
        if (left is null || right is null || left.Length != right.Length)
            return false;

        return CryptographicOperations.FixedTimeEquals(left, right);
#endif
    }

    public static string ToLowerHex(byte[] bytes)
    {
#if NETSTANDARD2_0
        const string HexChars = "0123456789abcdef";
        var chars = new char[bytes.Length * 2];
        for (int i = 0; i < bytes.Length; i++)
        {
            var b = bytes[i];
            chars[i * 2] = HexChars[b >> 4];
            chars[i * 2 + 1] = HexChars[b & 0x0F];
        }
        return new string(chars);
#else
        return Convert.ToHexString(bytes).ToLowerInvariant();
#endif
    }

    public static int Clamp(int value, int min, int max)
    {
#if NETSTANDARD2_0
        if (value < min) return min;
        if (value > max) return max;
        return value;
#else
        return Math.Clamp(value, min, max);
#endif
    }

    public static bool ContainsIgnoreCase(string source, string value)
    {
        if (string.IsNullOrEmpty(source) || string.IsNullOrEmpty(value))
            return false;

        return source.IndexOf(value, StringComparison.OrdinalIgnoreCase) >= 0;
    }

    public static async Task<string> ReadAsStringAsync(HttpContent content, CancellationToken ct)
    {
#if NETSTANDARD2_0
        ct.ThrowIfCancellationRequested();
        var task = content.ReadAsStringAsync();
        if (!ct.CanBeCanceled || task.IsCompleted)
            return await task.ConfigureAwait(false);

        return await WaitWithCancellationAsync(task, ct).ConfigureAwait(false);
#else
        return await content.ReadAsStringAsync(ct).ConfigureAwait(false);
#endif
    }

    public static async Task<Stream> ReadAsStreamAsync(HttpContent content, CancellationToken ct)
    {
#if NETSTANDARD2_0
        ct.ThrowIfCancellationRequested();
        var task = content.ReadAsStreamAsync();
        if (!ct.CanBeCanceled || task.IsCompleted)
            return await task.ConfigureAwait(false);

        return await WaitWithCancellationAsync(task, ct).ConfigureAwait(false);
#else
        return await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
#endif
    }

    public static async Task<string?> ReadLineAsync(StreamReader reader, CancellationToken ct)
    {
#if NETSTANDARD2_0
        ct.ThrowIfCancellationRequested();
        var task = reader.ReadLineAsync();
        if (!ct.CanBeCanceled || task.IsCompleted)
            return await task.ConfigureAwait(false);

        return await WaitWithCancellationAsync(task, ct).ConfigureAwait(false);
#else
        return await reader.ReadLineAsync(ct).ConfigureAwait(false);
#endif
    }

#if NETSTANDARD2_0
    private static async Task<T> WaitWithCancellationAsync<T>(Task<T> task, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var reg = ct.Register(static state => ((TaskCompletionSource<bool>)state!).TrySetResult(true), tcs);
        var completed = await Task.WhenAny(task, tcs.Task).ConfigureAwait(false);
        if (completed != task)
        {
            ct.ThrowIfCancellationRequested();
        }
        return await task.ConfigureAwait(false);
    }
#endif
}
}
