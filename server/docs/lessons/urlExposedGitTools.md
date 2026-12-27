---
title: git-dumper and GitTools
type: lesson
summary: Both reconstruct a repository from an exposed metadata directory over plain HTTP.
---

Both reconstruct a repository from an exposed metadata directory over plain HTTP. They differ in approach and in what they recover, and the difference matters most when directory listing is disabled.

## Reconstructing Without Directory Listing

The straightforward case is a server with directory listing enabled, where the whole directory can simply be walked and downloaded. That is uncommon on modern servers, so both tools are built for the harder case: the files exist and are individually retrievable, but nothing will tell you their names.

The technique is to start from the files whose names are fixed, parse them, and follow the references they contain. The index and the reference files name commits, commits name trees, trees name blobs, and each of those is fetched by its own hash-derived path. From a handful of known filenames the tools recover the entire object graph.

git-dumper does this end to end and produces a working repository. GitTools is a set of separate utilities covering finding, dumping, and extracting, which is more flexible when a dump is partial and you want to work with what was recovered.

### Key points

- Directory listing is usually disabled, so the tools follow object references
- Fixed filenames provide the entry point into the object graph
- git-dumper produces a working repository end to end
- GitTools is modular, which helps with partial recoveries

## What Recovery Misses

Recovery is frequently incomplete, and a partial result is still valuable. Objects may have been packed in ways that make some unreachable, the server may block some paths, or the exposed directory may itself be pruned. A dump that recovers most of the tree still gives you most of the source.

Ignored files are not in the repository at all. A production configuration file excluded from version control will not be recovered, which is a reminder that this finding and the file-exposure finding complement each other rather than replacing each other.

Objects that were never packed are recoverable individually, and that is exactly where deleted secrets live. If a tool reports partial success, it is worth extracting whatever objects were recovered and reading them, rather than treating an incomplete dump as a failure.

### Key points

- Partial recovery is normal and still valuable
- Ignored files were never in the repository to begin with
- Loose objects are where deleted content is usually found
- An incomplete dump is worth reading rather than discarding

## Practical tips

- Run both tools if the first produces a partial result; their approaches differ
- Search the recovered history for secrets before reading the current files
- Look at deleted and amended commits specifically
- Read deployment and infrastructure files; they name systems recon did not find
- Keep the recovered repository out of anywhere it could be published
- Delete it once the report is filed, and say so

## Further reading

- [git-dumper](https://github.com/arthaud/git-dumper): Reconstructing a repository from an exposed metadata directory
- [GitTools](https://github.com/internetwache/GitTools): Finder, dumper, and extractor as separate utilities
