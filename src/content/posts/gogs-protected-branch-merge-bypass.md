---
title: "Breaking Protected Branches in Gogs Through the Pull Request Merge Path (CVE-2026-133113)"
date: 2026-12-07
categories: ["Blog"]
tags: ["Gogs", "Authorization", "Protected Branches", "CWE-863", "Web Security", "Research", "CVE-2026-133113"]
author: "z3r0s"
draft: false
---

## A boundary that quietly isn't there

Protected branches are a trust boundary that teams treat as load-bearing. They
are how a project says "nobody writes to `main` without review," how an
organization keeps external contributors and junior developers off release
history, and how a maintainer sleeps at night after granting Write access to
someone they only half trust. The whole point is that Write access is not the
same as permission to touch the protected branch.

In Gogs that boundary holds for a direct push and evaporates for a pull request
merge. A collaborator who has Write access but is deliberately excluded from a
branch's push whitelist cannot `git push` to that branch, and the server will
tell them so. But if they route the exact same change through a pull request and
click Merge, it goes in. No whitelist check, no review gate, nothing. The lock on
the front door is real; the side door was never fitted with one.

What makes this interesting, and worth reading past the summary, is that the bug
is not a missing `if`. The protection is real and it works. It simply depends on
a piece of context that the merge path structurally cannot provide.

## Anatomy of the control: enforcement that runs on a handshake

Branch protection in Gogs is enforced server-side by the git pre-receive hook.
Every push that reaches a repository is supposed to pass through it, and the hook
decides whether the push is allowed given the branch's protection rules.

The subtlety is in how the hook knows it is running inside a legitimate,
policy-bearing Gogs operation. It keys off an environment variable,
`SSH_ORIGINAL_COMMAND`, and if that variable is absent it assumes the push is not
one it should police and bows out immediately (`cmd/gogs/hook.go:63`):

```go
func runHookPreReceive(_ context.Context, cmd *cli.Command) error {
    if os.Getenv("SSH_ORIGINAL_COMMAND") == "" {
        return nil // no handshake present, skip every protection check below
    }
    // ... whitelist, required review, and all other enforcement lives here
}
```

So the real contract of branch protection is a three-part handshake:

1. an application handler initiates the write,
2. the push that handler performs carries the Gogs hook environment
   (`SSH_ORIGINAL_COMMAND` plus the user and repo identity), and
3. the hook, seeing that environment, runs its policy checks.

Break any link and the protection silently does nothing. The legitimate write
paths honor the contract. HTTP push and the web editor's `UpdateRepoFile`
(`internal/database/repo_editor.go:226`) both call `ComposeHookEnvs()`
(`repo_editor.go:64`), which sets the variables, so the hook fires with full
context and enforces the rules.

## Following the merge, and watching the handshake fall apart

The pull request merge path breaks the contract in two independent ways, and
either one alone is enough.

**The handler never checks.** `MergePullRequest`
(`internal/route/repo/pull.go:401`) is gated only by `reqRepoWriter`. It never
calls `GetProtectBranchOfRepoByName`, never consults the whitelist, never looks
at review requirements. It validates that the PR can merge and calls into
`pr.Merge()`. There is no application-level protection check anywhere in it.

**The push starves the hook.** `pr.Merge()` builds the merge commit in a
temporary workspace and pushes it to the base repository
(`internal/database/pull.go:314`):

```go
if err = git.Push(tmpBasePath, baseGitRepo.Path(), pr.BaseBranch); err != nil {
    return errors.Newf("git push: %v", err)
}
```

This push passes no options and no environment. So the merge commit lands on the
protected branch with `SSH_ORIGINAL_COMMAND` unset, which means the hook returns
at its very first line and skips every check.

## The structural dead end

Here is the part that elevates this from oversight to design flaw. Even a
developer who noticed the problem and wanted `pr.Merge()` to pass the hook
environment could not do it with the library as written. The git-module `Push`
function (`github.com/gogs/git-module@v1.8.8/repo.go:258`) takes a `PushOptions`
that exposes only `Timeout` and `CommandOptions`:

```go
func Push(repoPath, remote, branch string, opts ...PushOptions) error {
    var opt PushOptions
    if len(opts) > 0 { opt = opts[0] }
    cmd := NewCommand("push").AddOptions(opt.CommandOptions).AddArgs("--end-of-options", remote, branch)
    _, err := cmd.RunInDirWithTimeout(opt.Timeout, repoPath)
    return err
}
```

There is no `Envs` field. The function physically cannot forward environment
variables to the git child process. So the one mechanism branch protection relies
on, the hook environment, is unreachable from the merge path by construction. The
handler does not check, the library cannot carry the context, and the hook
therefore never runs. Three layers each quietly assume one of the others is doing
the enforcement, and none of them is.

## How the gap surfaced

I came at this from the enforcement point and worked outward, because the quickest
way to find an unenforced path is to understand exactly what enforcement depends
on. Reading the pre-receive hook showed that everything hinged on
`SSH_ORIGINAL_COMMAND`, so the whole question reduced to: which write paths set
that variable, and which do not. A grep for the variable and its setter,

```
grep -rn "SSH_ORIGINAL_COMMAND\|ComposeHookEnvs" .
```

showed the HTTP and web-editor paths wiring it in. I then enumerated the other
writers,

```
grep -rn "git.Push(" internal/database/
```

which led straight to `pr.Merge()` pushing with no environment. Confirming that
git-module's `PushOptions` had no field to carry one, and that the merge handler
added no compensating check, closed the loop. Then I reproduced it.

## Proof of concept

Tested on Gogs 0.14.3 (latest stable release). Repository `testadmin/test-repo`
with `main` protected and only user id 1 whitelisted. `regularuser` (id 2) has
Write access but is not in the whitelist.

First, establish that the front door is locked. A normal push by the
non-whitelisted collaborator is correctly rejected:

```
remote: Gogs: Branch 'main' is protected and you are not in the push whitelist
! [remote rejected] main -> main (pre-receive hook declined)
```

Now reproduce precisely what `pr.Merge()` does internally, a push to the base
repository with no hook environment:

```bash
BASE_REPO="/data/repos/testadmin/test-repo.git"
git clone "$BASE_REPO" /tmp/merge-workspace && cd /tmp/merge-workspace
echo bypass > merged-via-pr.txt && git add . && git commit -m "merge pull request"
unset SSH_ORIGINAL_COMMAND
git push "$BASE_REPO" main
```

```
To /data/repos/testadmin/test-repo.git
   0747518..2205841  main -> main
```

The push succeeds, because the hook exited before checking anything. Finally,
prove the hook itself is not broken, only starved, by supplying the handshake:

```bash
SSH_ORIGINAL_COMMAND=1 GOGS_AUTH_USER_ID=2 GOGS_REPO_ID=1 git push "$BASE_REPO" main
```

```
remote: Gogs: Branch 'main' is protected and you are not in the push whitelist
! [remote rejected] main -> main (pre-receive hook declined)
```

The enforcement logic is correct. The merge path simply never gives it the
context it needs. The real-world attack is quieter than this reproduction: a
Write collaborator opens a pull request targeting the protected branch and clicks
Merge in the web UI, and the change lands with none of the protections applied. A self-contained, non-destructive Python reproduction is published at [github.com/z3r0s6/CVE-2026-133113](https://github.com/z3r0s6/CVE-2026-133113) as `exploit.py`.

## Root cause and remediation

The root cause is that branch protection was implemented as a property of the git
transport (via the hook and its environment handshake) rather than as an
application-level authorization decision, and one write path, the PR merge,
neither carries the transport context nor re-implements the decision.

There are two fixes and the robust posture is to do both:

1. **Authorize at the application layer.** In `MergePullRequest`, before calling
   `pr.Merge()`, call `GetProtectBranchOfRepoByName` for the target branch and
   verify the merging user against the whitelist and any required-review policy.
   This is the stronger fix because it does not depend on the hook plumbing being
   correct and it keeps the decision where the user identity is unambiguous.
2. **Repair the handshake.** Add an `Envs` field to git-module's `PushOptions` so
   `pr.Merge()` can pass `ComposeHookEnvs()` the same way `UpdateRepoFile` does,
   restoring hook enforcement for the merge push.

Option one closes the hole on its own. Option two is defense in depth and fixes
the underlying reason the hook was bypassable in the first place.

## Impact

This negates protected branches for the merge path, which is the path teams
actually use day to day. A collaborator with only Write access can merge any pull
request into any protected branch even when they are explicitly excluded from the
whitelist and even when the branch is meant to require review. Write collaborator
access is routinely handed to external contributors and junior engineers on the
understanding that direct writes to critical branches are off limits. This finding
erases that understanding, which breaks mandatory review and lets untested or
malicious code reach release branches with a single click.
