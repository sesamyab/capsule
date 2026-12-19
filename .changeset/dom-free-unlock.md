---
"@sesamy/capsule": minor
---

Unlock DCA v1 content without a DOM

`unlockDcaDelivery` unlocks the `dcaData` and `sealedContent` from `publisher.render()` and returns the readable content, so a server or an edge worker can unlock an article for a signed-in reader. Until now v1 content could only be read from a page in the browser.

You send the unlock request yourself in `unlockFn`, with the reader's credentials. The function keeps no keys between calls, so one reader's keys are never used for another.
