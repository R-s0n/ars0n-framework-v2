---
title: Choosing a Wordlist
type: lesson
summary: Wordlist choice decides what a content discovery run can possibly find, and a bigger list is not automatically a better one.
---

Wordlist choice decides what a content discovery run can possibly find, and a bigger list is not automatically a better one. A list matched to the target finds more with fewer requests than a generic million-line list, and it finishes in time to act on.

## Start Small, Then Go Wide

Begin with a small curated list such as common.txt or quickhits.txt. Two hundred to a few thousand entries is enough to learn the target's response shapes, set the filters correctly, and catch the obvious wins, which are more common than people expect.

Then move to the raft family: raft-medium-directories and raft-medium-files at roughly thirty and seventeen thousand entries are the standard working lists, and raft-large or directory-list-2.3-big when a target justifies the time. These are ordered by observed frequency, so the useful results tend to arrive early even if you stop the run.

Consolidated lists exist that merge many sources and deduplicate them, which trades precision for coverage. They are a reasonable single choice when you have no information about the stack, and a poor one once you do.

### Key points

- common.txt or quickhits.txt to tune filters and catch the easy wins
- raft-medium-directories and raft-medium-files as the working default
- raft-large or a big directory list when the target justifies it
- Frequency-ordered lists deliver their value early

## Tailor It to What You Know

Once you know the technology, use a list built for it. A PHP application wants .php extensions and PHP-specific paths; a Java application wants a different set entirely; an API wants API-shaped route names rather than website directory names. The same request budget spent on a matched list finds substantially more.

Build target-specific lists as you go. Words from the application's own pages, its JavaScript, its error messages and its naming conventions make an excellent custom list, because internal naming is consistent and rarely appears in any public wordlist.

Keep the framework's uploaded wordlists purposeful. A list you assembled for a previous target is usually the wrong list for this one, and a stale list quietly costs you both time and coverage.

### Key points

- Match the list to the stack once the stack is known
- Harvest words from the application's own text and scripts
- Internal naming conventions are consistent and never in public lists
- A previous target's list is rarely the right one for this target

## Practical tips

- Small list first, always, to set the filters
- Add extensions matched to the stack rather than fuzzing every extension
- Build a custom list from the target's own vocabulary
- Prefer a matched list over a bigger list when you have to choose
- Delete stale uploaded lists; they cost coverage without anyone noticing

## Further reading

- [SecLists Discovery - Web Content](https://github.com/danielmiessler/SecLists/tree/master/Discovery/Web-Content): The raft, common and quickhits families
