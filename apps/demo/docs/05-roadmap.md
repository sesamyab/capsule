# Roadmap

## Move to DCA v1

[In progress]

Capsule is moving from its own 0.10 format to
[DCA v1](https://github.com/publishlab/delegated-content-access), so that it works
with other DCA publishers and issuers.

| Step | Status |
| --- | --- |
| `@sesamy/capsule` reads both formats | Available under the `next` tag |
| `@sesamy/capsule-server` 1.0 renders DCA v1 | Available under the `next` tag |
| Sesamy issues keys for DCA v1 pages | Available |
| Sesamy JS reads DCA v1 pages | Available |
| `sesamy/capsule-publisher` 2.0 renders DCA v1 from PHP | Coming |
| 0.10 is removed | When no 0.10 pages are being unlocked |

## Unlock in Front of an Existing CMS

[Under consideration]

Today the [server unlock](/server-unlock) runs where the article is rendered. A
Worker in front of a CMS could instead read the encrypted article from the
finished HTML, unlock it and put the text back.
