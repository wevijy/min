# Changelog

All notable changes to Min are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The first release is the beta 0.1.0.

A release is a tag `vX.Y.Z`; the APK and the node program are built from that
commit. While the first number is 0:

- the **third** number grows when a release only fixes things. Versions that
  differ in it alone work together;
- the **second** grows when there is something new, or when an older Min may
  not understand this one. In that case the section says so in its first line,
  because both people, and their node, have to update.

The number changes only with a release. Work merged after it waits under
[Unreleased]; a build made in between carries the last number and its own
commit. `0.0.N` below were internal builds and were never published. This file
says what a user or a packager would care about; the rest is in `git log`.

## [Unreleased]

## [0.1.0] — 2026-12-31

The first public release, a beta. Nothing older was published, so nobody has to update.

Min is a messenger for Android that works without the internet: two people write to each other over Bluetooth, over the same Wi-Fi, or through a node that one of them or a friend keeps on a server. There is no account and no phone number. Text, photos, voice messages, files, reactions, disappearing messages, blocking and an encrypted backup work.

- **To install:** Android 10 or newer on a 64-bit phone. Take the APK with `arm64-v8a` in its name; the `x86_64` one is for emulators.
- **To put a node on a server:** `deploy/README.md`, or Settings → Network → Add node in the app.
- **What to know first:** there has been no external security audit, and before this release only the author had tried Min, on a few phones. Do not rely on it where a leak would do serious harm. What an observer can see is listed in `SECURITY.md`, known problems in `docs/known-issues.md`.

The lists below are what changed since the last internal build, 0.0.21.

### Added

- `deploy/install.sh` sets a node up on a server with one command: it asks one question, installs a service that survives a reboot, opens the firewall port and shows the QR. The `min-node` menu then shows the link, updates, copies the keys, moves the node, advises on protecting the server and removes it. A lost connection does not leave the node half installed, and a second run gives the link of the node that is already there.
- `min serve --show-link` shows the QR code as well as the link.
- Settings → Network → Add node can put a node on your own server: enter its address and a password or a key, and Min installs the node, adds it to the list and advises how to protect the server. The login, password and key are not kept.
- A tap on a node in Settings → Network opens its page: change the server and port, share the node as a QR code or a link, keep mail on it, remove it. The list shows how fast a connected node answers and has a switch to connect each one.
- `deploy/release.sh` builds the node for x86_64 and ARM from one commit in one run and signs both together.
- The first launch and Settings → Network say how to write over the internet: no node is built in, and both people need the same one.
- "Send card" sends your contact card as a file through any messenger; your friend opens the file and Min offers to add you. The link was too long for a single message.
- Settings → Network says what a node is before the list of nodes, and what it does with messages for someone who is offline.
- Settings remind you to save a backup once the recovery phrase is checked: the phrase alone does not bring an account back.

### Changed

- A release is one APK per architecture, and the one for phones is 21 MB instead of 62: it no longer carries the emulator's half, and its libraries are compressed. A 32-bit phone, which Min does not support, is meant to refuse it at install.
- The app's texts are plainer in both languages and call one thing by one name: a contact card, a node, a node that keeps messages, holding phones together.
- The first screen says that your contacts see your name. It used to say that people nearby do, and they do not.
- The help of `min` explains every option in plain words and no longer offers Reticulum's `rnsd` as a peer: Min does not talk to Reticulum nodes.
- The log of a node and the diagnostics you share from the app say what happened in words, without the numbers of our internal tasks.

### Security

- Releases are signed so that breaking one algorithm is not enough to forge them. A node release carries three signatures (Ed25519, RSA-4096 and the post-quantum ML-DSA-65), and the installer refuses a release that lacks one. On a server with OpenSSL older than 3.5 the first install cannot check the third and says so; updates check all three. The APK carries RSA-4096 for every phone and a pair of RSA-4096 and ML-DSA-65 that Android 17 and newer check.
- A file left on a node no longer tells the node who sent it and to whom. The node used to learn both permanent addresses. The phone and the node both have to be updated: with an older node, a file arrives only while the sender is online.

### Fixed

- A node that was on when the backup was made is on after a restore. It used to come back switched off, so friends far away could not reach you until you turned it on.
- A removed node is gone from Settings → Network for good and no longer keeps your messages. It used to stay as "Found on the network", and nothing could remove it. Any node found on the network can now be taken off the list with a tap.
- "Keep my mail here" on a node works at once. It used to be saved but had no effect until Min was restarted: messages for someone offline were not left on the node, and waiting ones were not collected.
- The recovery phrase screen says what a new phone needs: the phrase, the password and the backup file. It used to promise that the phrase was enough.
- An empty chat with someone far away says that a common node is needed, instead of promising that the message leaves when they come online.
- The question about working in the background comes with the first contact, not over the empty first screen.
- "Write" on a card opened from a link adds the contact before the chat opens. It used to open a chat with nobody behind it: the name turned into letters and digits and the message never arrived.
- A Bluetooth call the radio fails is made again at once, so a contact nearby connects sooner after Min starts.
- A changed profile photo that waited while Min was locked goes to your contacts as soon as you unlock; before, it could wait up to an hour.
- A message that went to a storage node while you were briefly unreachable is picked up as soon as the contact is connected again, not up to five minutes later.
- A message left on a storage node for a contact who meanwhile reinstalled the app from a backup is sent again once they are back; before, it was lost without a word.
- After a contact restores Min from a backup, read marks, reactions and the profile photo you send reach them again; they were resent without end and never opened.
- While Min is locked, a profile photo waiting for a contact no longer makes the phone ask the network for that contact every few seconds all night; it drained the battery.
- After an account is restored from an old backup a second time, or from an old one and then a newer one, contacts find it again; messages stopped both ways until cards were exchanged anew.
- A voice message you start recording right after opening Min is no longer lost to the start-up cleanup.
- A message to a contact whose Min has just been restarted or updated arrives in seconds even if the contact writes nothing; it could wait for up to eleven minutes with both phones side by side.
- A long press on a file's name or a video in a chat opens the message menu (reply, forward, delete).
- A message sent just as the other phone loses Wi-Fi goes over Bluetooth at once when both are in range, instead of waiting for the next retry.
- Scrolling up in a chat reaches its first message; it used to stop at the last 500. A tap on a quote reaches the quoted message however old it is.
- Min opens faster with a long history: it reads the last messages of each chat at start and the older ones as you scroll to them.
- A PC node over Bluetooth closes its connections when you stop it; the phone used to hold a link nobody answered on.
- A PC linked to a phone over Bluetooth notices that the phone has dropped the link after changing its address, and connects again, instead of writing into a dead link.
- A file download that fell back to Bluetooth because Wi-Fi failed for a moment returns to Wi-Fi by itself, instead of staying on Bluetooth to the end.
- The menu of a message no longer closes by itself when a photo above loads, a new message comes or the keyboard hides.
- A voice message weighs about 40 % less: the sound is the same, the file no longer spends almost half of itself on headers.
- The first message after you or your contact restarted Min no longer waits 30 to 40 seconds when both are in reach.
- After you unblock a contact, the chat says that you need to exchange contact cards again and opens the exchange; it used to take messages and only show them as waiting.
- A file no longer stops for minutes when its sender has just restarted Min.
- After a storage node restarts, a client that collects mail under its permanent address gets it on the next try, not a quarter of an hour later.
- A message that did not get through while a contact nearby was away is sent again about 10 seconds after the contact is back, not 30.
- When Android keeps refusing to send over a Bluetooth connection, Min drops it after a second and takes another way instead of waiting a minute.
- Min starts by itself after the phone restarts and after Min is updated, so messages arrive without opening it; stopped with "Stop", it stays stopped.
- A file that began to travel over Bluetooth moves to Wi-Fi when Wi-Fi comes back; a phone that had left Wi-Fi was still counted as reachable there.
- A new message vibrates, also on phones that give no vibration of their own.
- Playing a voice message no longer shows its forwarded copies as playing too, and a tap on a copy plays that copy.
- A voice message or a photo sent to someone whose Min has just restarted no longer waits up to a minute for the old connection to give up.
- Two phones side by side find each other over Bluetooth again after a restart of Min; a connection left half-made kept them apart for minutes.
- The clock mark of a disappearing message stands on the messages that disappear, not on every message of a chat whose timer is on; it no longer goes away when the timer is switched off.
- A voice message longer than about a minute shows its wave and length on slower phones too.
- The contact card QR code has larger squares, so a weaker camera reads it more easily.
- The screen no longer goes out while a QR code is shown or scanned.
- Messages and files no longer get stuck for a minute when they go over Bluetooth while Wi-Fi is on too: Min cut the data into pieces larger than Bluetooth takes, and Android dropped them.
- After Min is updated or restarted on one phone, messages go over Bluetooth again: the other phone kept a dead connection, and some phones broke off every new one.
- After Min restarts or a Bluetooth connection breaks, the first message no longer waits half a minute or longer: Min notices a dead connection at once and asks for the contact again as soon as they are nearby.
- Messages over Bluetooth no longer wait 10 to 50 seconds now and then: Min could mix up the order of the pieces it received, and then the whole message had to be sent again.
- After Min restarts, a neighbour comes back over Bluetooth sooner: Min no longer waits 15 seconds on a connection left from before the restart.
- A contact next to you on the same Wi-Fi shows as nearby even when the network loses packets; one lost packet used to hide them until the phones reconnected.
- A long message or voice the other phone could not open is no longer shown as delivered; it is sent again.
- When two phones call each other over Bluetooth at the same moment, the call left without an answer no longer breaks the working connection a minute later.
- A short message lost on the way goes again in a few seconds instead of 40.
- A contact nearby is still shown as nearby after Min is closed with Back and opened again.
- An open chat no longer stands still, with new messages coming only as notifications, after Android starts Min over a Min already on screen.
- A message that came straight from a phone nearby is no longer marked as relayed.
- Contacts, the "+" list, Forward and search show a contact's photo instead of a letter, as the chat list does.
- With large text the ways a contact is reachable, the amount of data used and the line under the name in About are no longer cut, split or pushed aside.
- With large text the buttons of a contact request and of the contact card no longer break in the middle of a word.
- The camera keeps its focus while it reads a contact card from another screen.
- "Delete all data" removes the Downloads/Min folder too, as it says; when files stay there that Android does not let Min delete, it says so before erasing and offers to open the folder.
- A node added from its link before the first start is finished is connected by itself afterwards; it used to be saved but left off.
- A node can be switched on over mobile data without a Wi-Fi network; Min used to answer "Wi-Fi is off".
- Scanning a node's QR code opens the same viewfinder as a contact card, not the old full-screen scanner, and says at once when the code is not a node's.
- The counters in "About" keep counting after Min restarts and move while the screen is open; they started from zero every time.
- A file coming in through a relay no longer hangs when Wi-Fi drops and the relay missed one Bluetooth packet; it could stand still for up to an hour.
- Contacts whose phones' clocks differ find each other, however far apart the clocks are, and one-time and public links work with a wrong clock too; two hours used to be enough to keep them apart without a word. The chat now says that the clocks differ.
- A contact request shows the person's name as soon as it arrives; it could stay a string of letters and digits until something else happened in the app.
- When Min stops or the phone's Bluetooth goes off, no Bluetooth connection stays open behind it; now and then one did, and the other person went on seeing you nearby.
- A Bluetooth connection refused by the other phone is tried again after a pause that grows to a minute, and a phone that closed its connection gets a new one at once; Min could redial several times a second for minutes and drain both batteries.
- Read marks, "downloaded" marks and reactions no longer stop for good when the other person's Min was killed right after the first messages: the keys are saved before they are confirmed, and a lost key is noticed and replaced within about a minute.
- A person whose contact request you blocked before they wrote anything stays in the blocked list after Min restarts, so they can be unblocked; their link now asks to unblock them first.
- `min run` finishes on Ctrl-C and SIGTERM by itself and saves its state, as `min serve` does.
- When someone else has already used the one-time link of a saved contact, adding the new link they send brings the chat back to life and delivers what was waiting; the new link was accepted on screen but had no effect.
- A contact deleted and added again gets its name back; it was shown as a string of letters and digits until Min was restarted.
- A message to a contact who walked out of direct range now goes round through a relay within about 15 seconds; it could wait for minutes on the dead direct link.
- A contact whose Min was stopped (not just minimised) leaves "nearby" within a minute; it used to stay there as long as the phones were in Bluetooth range.
- A contact added from a card is shown as nearby as soon as you are next to each other, without a first message.
- Swapping cards both ways no longer leaves the other person's request waiting: taking their card accepts it.
- "N more Min devices nearby" counted connections, so two phones could read as six: the app now says only that other Min devices are nearby.
- The "read" tick now reaches the sender when the contact was added only from a card (link, QR or a tap of the phones), with no earlier chat.
- A first message to a new contact no longer stalls for minutes when the link drops for a few seconds while the secure session is being set up.
- A message lost right after the secure session with a contact comes up is sent again within about 40 seconds, not after four minutes.
- A read mark, reaction or other notice to a contact who has just restarted the app now arrives within about a minute, not after twelve.
- Contacts added from each other's cards no longer resend every read mark several times: the secure pairing between them now completes.
- "Typing…" now reaches a contact added from their card.
- Read marks, listened marks and reactions are not sent to someone whose contact request you have not accepted yet; they go once you accept. The same now holds for screenshot notices, "downloaded" marks and bug-report requests.
- Reactions, read and listened marks, screenshot notices, the screen policy, avatars and "downloaded" marks are no longer lost when the other person is out of reach: they wait, survive a restart of the app, and go through the storage node too. A reaction that arrives before its message is kept and shown with it.
- A file coming in over Bluetooth now moves to Wi-Fi as soon as the contact is reachable there, instead of finishing slowly over Bluetooth.
- An idle connection to a contact now closes before its private address changes on the hour, so it no longer ties the old address to the new one.
- Deleting a sent photo in Data and storage now also frees the encrypted copy kept for resending it, and an open chat shows the photo as removed at once.
- Asking a contact for a bug report while they are out of reach no longer fails silently: the request waits for them, and you are told it is waiting and when it has gone.

## [0.0.21] — 2026-12-18

### Changed
- Appearance: message text size is a slider (12–22) that changes only the
  text of messages; the app-wide S/M/L scale is gone, and the old choice
  carries over. The theme is picked from three picture cards, and chat
  wallpapers come in six colours with optional patterns, chosen on their own
  screen.
- Data and storage: "Clear cache" frees only temporary files and unfinished
  downloads; files in chats are deleted separately, per chat, by type
  (photos, videos, voice messages, documents) or for all chats, with files
  sent to you and files you sent shown and deleted apart, and a warning that
  they cannot be downloaded again.
  The "keep files" age limit removes only files sent to you. The "More" page
  is gone: its settings are on the page itself, and the mail node is under
  Network → Nodes.
- An unused one-time contact link expires after 7 days, and the card says so.
- The `min` command line keeps each account in a directory with a random
  name; the account name is no longer part of any file name. Accounts made
  by earlier versions move on first use.
- The app no longer keeps asking a storage node that refuses it: it waits
  until the node changes, or for as long as a busy node asks, saving data
  and battery.
- Adding someone to a private storage node's access list lets them in on
  their own after the node restarts, without restarting their app.
- The app no longer re-sends its encryption keys (about 7 KB) to the mail
  node on every start or to a node that refuses it, and sends them again
  when the node has lost its data.
- Files transfer faster: a fast connection reaches full speed sooner, and
  slower links send more of a file per round trip.
- New messages notify with Min's own short sound.
- The glass bars stay glass when the phone's contrast is set to medium; only
  high contrast or outline text makes them solid.

### Added
- Tapping a contact's photo on their card, or your own on your profile, opens it
  full screen; a sharper version is fetched from the contact on that tap.
- Search in Settings: find any setting by its name or by a familiar word, in
  English or Russian, even if it was typed in the wrong keyboard layout.

### Fixed
- Mail waiting on the mail node arrives within seconds after the phone comes
  back in range, instead of up to 15 minutes later, without extra radio
  traffic when the connection flaps.
- The cache size shown in Data and storage now equals what clearing frees.
- A file download no longer stands still for about 15 seconds when a single
  request on the way is lost, and no longer pauses when the confirmation of
  a received part is lost.
- Your own photo in Settings and on your profile is sharp instead of
  pixelated.

## [0.0.20] — 2026-12-14

Internal builds from 2026-12-14 on; changes since 0.0.19 (2026-10-26).

### Added
- Per-pair meeting addresses for contacts made through a contact card: the
  two sides look for each other on addresses derived from a shared secret
  that change hourly, not on the permanent address, and the secret is erased
  with the contact. The app and the command-line client do not announce
  their permanent address and name unasked and do not answer on that
  address; contacts added by a bare address and groups do not work until
  they move to per-pair addresses (see Known issues).
- The Nearby tab is now Contacts: a contact next to the phone gets a
  "nearby" mark from per-connection tags only contacts recognise, other Min
  devices nearby are shown as a count, and their announced names are no
  longer kept. Blocking a contact erases the pair's meeting secret.
- Mail between contacts made through a card waits on a storage node under
  a per-pair mailbox address that changes daily, and the app collects it
  under a throwaway identity: the node is not shown the recipient's address
  or keys. The app no longer collects mail filed under its permanent
  address. The node erases such an envelope only for its recipient, not for
  whoever downloaded it.
- Contact card links are one-shot; a second holder of a used link is told to
  ask for a new one. The owner can also make one public link that works for
  every holder until it is revoked.
- Message requests: a stranger who writes lands in "Want to add you", and a
  card link adds a contact only after "Add" is pressed.
- Message info for an incoming message says how it came: Bluetooth, Wi-Fi or
  the Internet, through how many relays, or from a mail node. The label is
  kept only on the phone, sealed like the message body.
- Choosing Min's language inside Min, apart from the phone's language.
- A media player on a messenger's level: playback speed and resume, seek
  thumbnails, picture-in-picture, background audio with a mini player. GIFs
  play in the chat; a voice message is recorded by holding the button.
- Photos: send the original as it is, or with its location removed (JPEG and
  other formats); a per-send "Remove metadata" for a photo sent as a file.
- Chat search jumps to the found message; a reply quotes an image with its
  thumbnail; a chat can be peeked into without sending a read receipt;
  delivery ticks in the chat list.
- Relaying for others has a daily mobile-data budget.
- Server nodes: `min serve` quick start, a static server build, and "Add my
  server" in the app. Links to server nodes over TCP use a TLS profile with
  a post-quantum hybrid key exchange.
- A copied contact link and copied message text leave the clipboard on a
  timer, as the recovery phrase does.
- A network node added or removed in Settings joins or leaves the running
  node; the other connections stay up.
- RustSec advisories are checked against `Cargo.lock` in the Rust gate.
- `.gitleaks.toml`, verified to distinguish a real secret from the project's
  golden-byte test vectors.

### Changed
- Redesigned onboarding, chat screen, chat list and contacts, and settings
  (a Telegram-like header, grouped rows, second-level screens). The bottom
  bar's indicator slides with the pages; every text field is rounded; the
  system bars follow the app's theme.
- Appearance: the four accent colours are clearly apart and keep their hue
  in both themes, sent bubbles take the chosen colour, and the wallpapers are
  mid-tone in the light theme and dark in the dark theme.
- The service notification is one status line, without transport buttons.
- The permanent address is no longer shown in the app; About keeps it behind
  a reveal.
- The app relays other people's messages from the first launch, and there is
  no full off. Relaying no longer waits for charging; it stops below a
  battery threshold.
- Faster transfers: the window follows the transport's queue and carries
  across a file's segments, grows by doubling up to the first loss, a lost
  part is asked for sooner, and a first failed link or mail sync is retried
  at once. A file held by a storage node is pulled from the node first.
- A bare `n1` node link is off by default.
- Unknown, reserved and must-understand fields are refused strictly; a
  message from a newer app says so instead of failing silently.
- A link's packet size follows the narrowest hop on its path.

### Fixed
- A restore from backup no longer loses contacts, "verified" marks, blocks,
  names from cards or account settings, and the app no longer shows the old
  account's data after it.
- Files download in the background and while the store is locked, resume
  after a change of link size, and an erased message or file does not come
  back on redelivery.
- A chat opens at its newest messages; the keyboard no longer jumps the list;
  the chat list shows the draft and the live name.
- Notifications arrive while the app is open, including "file received".
- Gaps in the app lock: history giving up behind the lock, a pause shown
  after the next PIN, a zero-second wait.
- Bluetooth: the reassembler no longer loses packets when a fragment is
  lost, one slow peer no longer holds up the others, and radio failures are
  shown in the notification shade and diagnostics; the first mail sync over
  Bluetooth no longer loses 30 seconds to a lost link proof.
- A message waiting for a contact who was away left up to an hour after the
  contact came back behind a relay. A relay now remembers a search for ten
  minutes and retells it to a node that connects, and the sender keeps its
  search alive; in the simulator the message leaves a quarter of a second
  after the return.
- A direct neighbour no longer learns the permanent address and the display
  name from the announce: the app and the command-line client do not
  announce them (see Added).

### Security
- The profile name is no longer kept in clear in the app's preferences, and
  the rollback anchor's key alias no longer names the account.
- A link's AEAD binds the packet's context.
- Mail carried for an absent contact and group copies parked on a storage
  node lie under the pair's mailbox and are uploaded under a throwaway
  identity: the node learns neither the sender nor the recipient.
- Dependency advisories closed: Guava CVE-2026-102554 on the release
  classpath, the OpenMLS 0.10 dalek advisory.

### Removed
- The `material-icons-core` dependency; the app draws its own icons.
- The chat list's network chip and connection status.

### Known issues
- Contacts added by a bare address, without a card, have no per-pair
  mailbox: mail for them is not left on a storage node, and they meet only
  while both are reachable. Groups and channels are hidden until they move
  to per-pair addresses.
- Group traffic is distinguishable from one-to-one traffic by the frame class
  in byte `[0]`, not by length.

## 0.0.19 and earlier — up to 2026-10-26

A summary of the internal builds before 0.0.20.

### Added
- Avatars over the wire: a 16×16 PNG travels in the same packet as the rest of
  the profile, within a 208-byte cap derived from the single-packet budget.
- In-chat message search, chat pinning, and a Saved-messages chat.
- Privacy toggles: typing indicators off (reciprocal), no-forward policy
  (`min:nofwd`) carried alongside the screenshot policy.
- A user-facing transport-mode toggle: relaying other people's traffic is
  off by default.
- `README`, `CONTRIBUTING`, `SECURITY`, and a bilingual `ROADMAP`.

### Changed
- **License changed from proprietary to Apache-2.0.**
- The post-quantum hybrid (X25519 ∧ ML-KEM-1024, Ed25519 ∧ ML-DSA-65 under an
  XChaCha20-Poly1305 AEAD suite) is now stated as the cryptographic baseline
  rather than a migration in progress. The classic RNS suite is not on the
  wire: the decoder names it only to reject it.
- Backup passphrase policy tightened from an OR-gate to an AND-gate.
- Local profile photos are stored as bytes rather than a content URI, which
  also fixed the photo being lost on restart.

### Fixed
- Cold-start stall under packet loss: a ~19-second window in which every send
  was rejected as already in flight. Measured 0 stalls in 480 runs against
  16 in 720.
- BLE reassembly could splice fragments from two packets into a plausible
  third one; closed with an inter-fragment timeout.
- Announce packets could exceed the wire budget (566 B against 475).
- Held opportunistic messages had no engine to release them: 0 deliveries in
  45 seconds became 10 out of 10.
- Group messages from an unknown sender were dropped silently.
- AutoInterface could not start without an explicitly named device.
- With no transport enabled, a sent message was not persisted anywhere while
  the UI said it would be delivered later; it is now queued as
  `awaiting_transport` and survives a restart.
