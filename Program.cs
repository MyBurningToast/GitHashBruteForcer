using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

string repoPath = args[0];
string targetPrefix = args[1];

const int saltLength = 10; // 16^10 is ~1.1 trillion values
const string hexChars = "0123456789abcdef";
const string existingTagStart = "\n[salt: ";
const string tagEnd = "]\n";

int[] wantedHexDigits = targetPrefix.ToLowerInvariant().Select(c => Convert.ToInt32(c.ToString(), 16)).ToArray();

byte[] commitText = RunGit(repoPath, "cat-file", "commit", "HEAD");
//Console.WriteLine(Encoding.UTF8.GetString(commitText).TrimEnd('\n'));
//Console.WriteLine();

// remove the salt tag from a previous run
int existingTagLength = existingTagStart.Length + saltLength + tagEnd.Length;
if (commitText.Length > existingTagLength)
{
    string commitTail = Encoding.ASCII.GetString(commitText, commitText.Length - existingTagLength, existingTagLength);
    if (commitTail.StartsWith(existingTagStart) && commitTail.EndsWith(tagEnd) && commitTail[existingTagStart.Length..^tagEnd.Length].All(Uri.IsHexDigit))
    {
        commitText = commitText[..^existingTagLength];
        Console.WriteLine("removed old salt tag");
    }
}

// the tag needs a blank line before it. also add newline if the commit doesnt end with one
string tagStart = commitText[^1] == (byte)'\n' ? "\n[salt: " : "\n\n[salt: ";
int tagLength = tagStart.Length + saltLength + tagEnd.Length;

// the tag length is constant, so the object header can be built once
byte[] objectHeader = Encoding.ASCII.GetBytes($"commit {commitText.Length + tagLength}\0");

// layout is [header][commit text][salt tag], only salt will change
byte[] saltTag = Encoding.ASCII.GetBytes(tagStart + new string('0', saltLength) + tagEnd);
byte[] hashBuffer = new byte[objectHeader.Length + commitText.Length + saltTag.Length];
objectHeader.CopyTo(hashBuffer, 0);
commitText.CopyTo(hashBuffer, objectHeader.Length);
saltTag.CopyTo(hashBuffer, objectHeader.Length + commitText.Length);
int saltOffset = objectHeader.Length + commitText.Length + tagStart.Length;

long saltCount = 1L << (4 * saltLength);
long winningSalt = -1;
long totalTried = 0;
int threadCount = Environment.ProcessorCount;
var stopwatch = Stopwatch.StartNew();

Console.WriteLine($"Searching for {targetPrefix} on {threadCount} threads");

var threads = new Thread[threadCount];
for (int threadIndex = 0; threadIndex < threadCount; threadIndex++)
{
    int firstSalt = threadIndex;
    threads[threadIndex] = new Thread(() =>
    {
        byte[] threadBuffer = (byte[])hashBuffer.Clone(); // each thread edits its own copy
        Span<byte> digest = stackalloc byte[20];
        long triedSinceReport = 0;

        // stride by threadCount
        for (long saltIndex = firstSalt; Volatile.Read(ref winningSalt) < 0; saltIndex += threadCount)
        {
            if (saltIndex >= saltCount) throw new Exception("salt space exhausted, raise saltLength");

            WriteSalt(threadBuffer, saltOffset, saltIndex);
            SHA1.HashData(threadBuffer, digest);

            // add to the shared counter in batches to keep contention low
            if (++triedSinceReport == 10_000)
            {
                Interlocked.Add(ref totalTried, triedSinceReport);
                triedSinceReport = 0;
            }

            if (MatchesPrefix(digest, wantedHexDigits))
                Interlocked.CompareExchange(ref winningSalt, saltIndex, -1);
        }
    });
    threads[threadIndex].Start();
}

long lastTotal = 0;
var lastCheck = TimeSpan.Zero;
while (Volatile.Read(ref winningSalt) < 0)
{
    Thread.Sleep(1000);
    long currentTotal = Interlocked.Read(ref totalTried);
    var elapsed = stopwatch.Elapsed;
    double currentRate = (currentTotal - lastTotal) / (elapsed - lastCheck).TotalSeconds;
    Console.WriteLine($"{elapsed.TotalSeconds,5:F0}s  {currentTotal:N0} tried  {currentRate:N0}/s");
    lastTotal = currentTotal;
    lastCheck = elapsed;
}

foreach (var thread in threads) thread.Join();

WriteSalt(hashBuffer, saltOffset, winningSalt);
string foundHash = Convert.ToHexString(SHA1.HashData(hashBuffer)).ToLowerInvariant();

// git adds the object header itself, so only the commit text goes in
byte[] minedCommit = hashBuffer[objectHeader.Length..];
string gitHash = Encoding.ASCII.GetString(RunGitWithInput(repoPath, minedCommit, "hash-object", "-w", "-t", "commit", "--stdin")).Trim();
if (gitHash != foundHash)
    throw new Exception($"git hashed it as {gitHash}, we found {foundHash}");

RunGit(repoPath, "update-ref", "HEAD", foundHash);

string foundSalt = Encoding.ASCII.GetString(hashBuffer, saltOffset, saltLength);
Console.WriteLine($"found {foundHash} with salt {foundSalt} in {stopwatch.Elapsed.TotalSeconds:F1}s, HEAD updated");
static void WriteSalt(byte[] buffer, int saltOffset, long saltIndex)
{
    for (int digitIndex = saltLength - 1; digitIndex >= 0; digitIndex--)
    {
        buffer[saltOffset + digitIndex] = (byte)hexChars[(int)(saltIndex & 0xF)];
        saltIndex >>= 4;
    }
}

static bool MatchesPrefix(ReadOnlySpan<byte> digest, int[] wantedDigits)
{
    for (int i = 0; i < wantedDigits.Length; i++)
    {
        int digit = i % 2 == 0 ? digest[i / 2] >> 4 : digest[i / 2] & 0xF;
        if (digit != wantedDigits[i]) return false;
    }
    return true;
}

static byte[] RunGit(string repoPath, params string[] arguments) => RunGitWithInput(repoPath, null, arguments);

static byte[] RunGitWithInput(string repoPath, byte[]? input, params string[] arguments)
{
    var startInfo = new ProcessStartInfo("git")
    {
        RedirectStandardInput = input != null,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false,
    };

    startInfo.ArgumentList.Add("-C"); // run git at target path
    startInfo.ArgumentList.Add(repoPath);

    foreach (var argument in arguments)
        startInfo.ArgumentList.Add(argument);

    using var gitProcess = Process.Start(startInfo)!;

    if (input != null)
    {
        gitProcess.StandardInput.BaseStream.Write(input);
        gitProcess.StandardInput.Close();
    }

    using var output = new MemoryStream();
    gitProcess.StandardOutput.BaseStream.CopyTo(output);
    string errorText = gitProcess.StandardError.ReadToEnd();
    gitProcess.WaitForExit();
    if (gitProcess.ExitCode != 0) throw new Exception($"git failed: {errorText}");
    return output.ToArray();
}


