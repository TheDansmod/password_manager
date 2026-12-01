# Tools

`migrate_legacy.py` (spec Section 12.1; written for the legacy program's
real format, GnuPG-encrypted JSON, not the pickle format an earlier
description assumed): decrypts a legacy `encrypted_pw_mgr.py`
vault (GnuPG-encrypted JSON) with `gpg`, validates it, and writes a
canonical pwv body to a pipe into `pwv import --from-stdin`. Standard
library only. It is not part of the binary, and it is for the owner's own
legacy vault, so the user-facing `README.md` does not describe it. Usage:
the script's docstring. Tests: `tests/mig.rs`.

# What I'd like to add:
- By default all the values for all the keys should be hidden. The current set of filters we are using to decide if a key should be hidden is quite conservative so secrets get displayed when they should not be. So let's adopt a security first approach. If a person wants to decrease the security, they can do it with a separate flag.
- Currently, when we don't know what all keys an entry has, we have to `show` the entry. This unnecessarily displays the values of keys as well. There should be a flag or command that displays only the keys in an entry. The most likely usecase is that a user wants to copy over the value of the entry. There is very rarely a requirement to see the value itself.
- Currently selection is quite difficult if one does not know the exact name of an entry. And entry names can be quite long and have extra context. For ease of selection, give each entry a unique number, or even better, a 4 letter (a-z) code (by default). That already gives 26^4 possible entries without clashing. Most users are never going to exceed this. But, to accomodate other usecases, please provide a mechanism that automatically increments the code for each entry if the current set of available codes is close to being exhausted. It can be checked at the start of the program and the user can be asked if they want to do an update if we are close to exhausting. Also, they should be assigned randomly so that knowing the highest code does not reveal the total number of actual entries - only an upper bound of the total number of possible entries.
- in each entry, each key-value pair must also be numbered (perhaps with a 3 or 4 digit number (with a similar mechanism to entry coding) instead of letters so that we can distinguish between entry and key). then we can do something like `copy axup.3704`. Again, they should also not be in direct increasing order, but randomly assigned. It is ok for two different entries to have the same key numbers, but within a entry, all key numbers must be unique.
- Since we are using ls for search, we should allow regex search in the pattern. Will this compromise security?
