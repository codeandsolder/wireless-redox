# Real regulatory database parser fixture

Unmodified wireless-regdb 2026.09.03 firmware-format v20 database, from
Arch package wireless-regdb 2026.09.03-1 on Asus. Distributed under the
included upstream LICENSE. SHA-256:
7e236caecd939c8ec98be4870bf30422f28ffef2565a38aaaa2d9ddabd0c2641.

This small (6348-byte) fixture exercises all 182 countries and 97 shared
collections in the released database, not a reconstruction of parser output.
It is test input only: it is not embedded as production regulatory authority.
The production module separately verifies the installed database's signature.

The accompanying detached PKCS#7 signature is unmodified from the same
package, SHA-256:
50332f0db09b8bcc719235ec4985c27377f2cc2f42abb7b5dcf951866c5a888a.
Used by the isolated real-kernel signed-loader qualification.
