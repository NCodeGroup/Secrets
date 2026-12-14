// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using SharpFuzz;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Runs one fuzz target under libFuzzer, replays inputs through a target, writes the seed corpus or lists the targets.
/// </summary>
// See ADR-1667.
internal static class Program
{
    /// <summary>
    /// The text that names each command.
    /// </summary>
    private const string Usage =
        "Usage: NCode.Secrets.Fuzz <target> | replay <target> <file or folder> | seed <folder> | list";

    /// <summary>
    /// Runs the command that the arguments name.
    /// </summary>
    /// <param name="args">A target's name, which runs it under libFuzzer; <c>replay</c>, a target's name and a file or
    /// folder of inputs; <c>seed</c> and the folder that receives the seed corpus; or <c>list</c>.</param>
    /// <returns><c>0</c> when the command succeeds; <c>1</c> when a replayed input fails its target; <c>2</c> when
    /// the arguments name no command.</returns>
    private static int Main(string[] args)
    {
        if (args is ["list"])
        {
            foreach (var name in FuzzTargets.Names)
                Console.WriteLine(name);
            return 0;
        }

        if (args is ["seed", var folder])
        {
            SeedCorpus.Write(folder);
            return 0;
        }

        if (
            args is ["replay", var replayName, var path]
            && FuzzTargets.TryGet(replayName, out var replayTarget)
        )
            return Replay.Run(replayTarget, path);

        if (args is [var targetName] && FuzzTargets.TryGet(targetName, out var target))
        {
            Fuzzer.LibFuzzer.Run(target);
            return 0;
        }

        Console.Error.WriteLine(Usage);
        return 2;
    }
}
