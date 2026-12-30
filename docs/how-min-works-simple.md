# How Min works — in plain language

This text is for someone who is not a programmer and wants to understand
what happens to their message. There is no code here and almost no jargon.
Everything is described the way Min works today; what is not built yet is
named as such. The detailed engineering version, with numbers and pointers
into the code, is [how-min-works.md](how-min-works.md).

[Русская версия](how-min-works-simple.ru.md)

## 1. How Min differs from an ordinary messenger

In an ordinary messenger your message goes to the company's server, and the
server passes it to the other person. With no internet, or with the server
out of reach, the message does not leave.

Min has no server it cannot live without. Phones pass messages to each other
directly: over Bluetooth, over a shared Wi-Fi network, or over the internet
when there is one. When two people are far apart, other people's phones can
pass the message along a chain — like a note handed down the rows.

There is no account either. No phone number and no email are needed. Your
"identity" in Min is a key that is created on the phone at first launch. It
leaves the phone only inside a backup you make yourself.

## 2. How phones find each other

Min has three ways to connect.

- **Bluetooth.** Works with no internet and no router, at about the range of
  a room or a yard. It is the slowest way: text and photos get through, a
  large file will take a long time.
- **Wi-Fi.** Phones on the same Wi-Fi network (at home, in an office, in a
  café) find each other by themselves. No internet is needed, a shared router
  is enough.
- **A node on the internet.** A node is a computer that is always on and
  reachable from the internet. You add its address yourself, for example from
  a link given by the person who runs it. People in different cities connect
  through a node. A node passes messages on and cannot read them.

Wi-Fi and Bluetooth are on in Min from the first launch. Wi-Fi can be turned
off in "Settings → Network". Bluetooth cannot: Min asks you to allow it and to
switch it on in the phone.

**Your phone carries other people's messages too**, so it helps people who
cannot reach each other directly. It cannot read them. Min says so at first
launch; there is no full off, but in "Settings → Network" you can limit it:
only above a battery level you set (on the charger it always helps), and only
so much a day over mobile data.

## 3. How to add a person

To write to someone you need their **card** — it holds their address and
keys. There are three ways to exchange cards.

- **QR code.** One person shows the code on the screen, the other points the
  camera at it. The code is "live": it changes on the screen, which lets it
  hold more data.
- **Touching phones (NFC).** Hold the phones together and both cards are
  exchanged in one touch.
- **A file or a link.** A card can be sent through any other messenger or by
  email. Such a card is for one person and works for 7 days.

### What "verified" means

When you scanned a QR code from a person's screen or touched their phone, you
saw with your own eyes whose key it is. Min marks such a contact "verified".

A file or a link gives no such certainty: it could have been swapped on the way.
So a contact added that way stays unverified, and Min asks again before the first
message. You can verify them later: compare the safety code on both screens
when you meet.

The mark is a hint for you. The encryption is equally strong with it and
without it; the mark answers "is this really that person", not "is this well
encrypted".

## 4. The path of one message

You wrote "Hi" and pressed "Send". Here is what happens next.

1. **The message is saved on your phone.** Before it is sent. If the app
   closes or the battery dies, it is not lost.
2. **The message is encrypted.** Only the other person's phone can open it.
   The key of the conversation changes with every message: if one key is
   ever stolen, it does not open the earlier messages.
3. **Min looks for a path to the other person.** Directly over Bluetooth or
   Wi-Fi, through a node, through phones in between — whatever is available.
4. **The message leaves.** Everyone who passes it on sees only encrypted
   data and the address to carry it to. Nobody sees the text.
5. **The other phone answers "received".** Only then do you get the delivery
   mark. It is a confirmation from the recipient, not from someone in
   between.

If there is no answer, Min tries again: first after half a minute, then less
and less often, but at least once an hour. This goes on for seven days. Then
the message is marked as not delivered, and you can send it again.

## 5. When the other person is offline

The other phone is switched off or far away. What happens depends on whether
you have chosen a **storage node** — a node that agrees to hold mail for
those who are out of reach.

- **A node is chosen.** Min seals the message in an envelope that only the
  recipient can open, and leaves it on the node. The node keeps the envelope
  for up to 30 days and hands it over when the recipient shows up. The
  message gets the mark "on a node". That is not yet "delivered": you learn
  that the recipient collected it only from their answer.
- **No node is chosen.** The message waits on your phone and leaves when you
  and the other person are both connected at the same time.

No storage node is chosen by default. You choose one in "Settings → Network".

## 6. Photos, voice notes and files

- A **photo** is scaled down and compressed before sending, so that it gets
  through even over Bluetooth. A **voice note** is recorded in a compact
  format. Both travel inside the message itself, so they also reach a person
  who is offline.
- A **file** — a document, a video, an archive — travels differently. The
  message carries only a "receipt": the name and the size. The recipient's
  phone downloads the file itself, piece by piece. If the connection breaks,
  the download continues from where it stopped. A file can be up to 1 GB.
  Small files download by themselves; for large ones Min asks first.

A file is encrypted once, on the sender's phone, and both sits and travels in
that form. If the sender put it on a storage node so the recipient can
collect it later, the node holds only encrypted data and has no key.

## 7. Groups and channels

The core of Min has groups (everyone writes to everyone) and channels (the
author writes, the others read). **In the Android app they are hidden for
now**: they are being brought to a state fit to show. Today the app offers
one-to-one chats.

## 8. What is protected

- **The contents of messages.** Encrypted on your phone and decrypted only
  on the other person's phone. Neither nodes nor phones in between see them.
- **Against future computers.** Part of today's encryption may one day be
  broken by quantum computers. Someone can record your conversation today
  and wait. So Min uses two locks at once — the familiar one and a new one
  built for such computers. To read a message, both must be broken.
- **Data on the phone.** Conversations and files are stored encrypted. Their
  key is held by Android's protected key storage and cannot be taken out of
  it.
- **App lock.** You can set a PIN or a fingerprint. When you leave Min, the
  key of the conversations is wiped from the app's memory. Messages that
  arrive meanwhile wait sealed and open when you come back.
- **Backup.** It opens only with the password and the 24 words together.
  Lose either one and nobody opens the copy, you included.

## 9. What people near you can see

This is worth knowing before you use Min in a crowded place.

- **That you have Min.** Min's Bluetooth signal differs from others, and any
  device nearby can see that.
- **Your name and permanent address — to nobody.** The phone does not send
  them to neighbours and does not respond when someone knocks on the
  permanent address: a receiver by a door does not recognise you by them,
  and a former contact who kept the address cannot check that you are near.
- **Your contacts can see that you are in reach, and that you are near.** A
  person you share a secret with can find you at the meeting addresses, and
  next to you sees you marked "nearby" — until you delete or block the
  contact.
- **Strangers nearby are only a number.** Phones next to each other trade
  short tags by which only contacts know each other. Anyone else sees random
  numbers, new every time: not who you are, not how many contacts you have,
  not that this is the phone from yesterday. The Contacts screen shows
  strangers as one line, "Other Min devices are nearby", without names, and
  their names are not kept on the phone.
- **Whoever walks beside you can follow the signal.** The phone changes its
  Bluetooth address every few minutes, but someone who stays near sees the old
  one go and the new one appear. A radio transmitter also has a "handwriting"
  of its own, and no app can change that.
- **Whoever holds your public link sees whether you are online**, until you
  revoke the link. A one-time link stops working after the first person takes
  it.
- **A storage node does not learn whose mail it holds.** Mail from your
  contacts waits there in a box that only the two of you can name, and your
  phone collects it without saying who it is. The node does see that
  several envelopes were taken by one visitor. A file left on the node names
  nobody either; the node sees its size and the time.

People you add by a card or a link find you at meeting addresses that only
the two of you can work out and that change every hour. For the same reason
groups do not work for now, and messages to people added by a bare address without
a card do not go through. Someone new who took your card comes as a request:
until you accept it, there is no chat in the list, no notification, and they
do not learn whether you read it.

What neighbours do not get: Min does not send your location, and the app
itself does not show the distance to a person. Your phone number, your email
and your contact list are not in what neighbours hear.

## 10. What Min does not promise yet

- **There has been no independent review.** The code was checked by its own
  developers. Outside security specialists have not looked at it yet.
- **Stealth.** Min protects *what* you write. *That you use it* is visible
  to people nearby, and *that you are in reach* to your contacts and to whoever
  holds your public link (section 9).
- **Protection against a compromised phone.** If the phone runs malware with
  full rights, it sees what you see. Whoever takes the phone unlocked can also
  work out the past meeting addresses of you and your contacts, and recognise
  the two of you in old recordings of the traffic; the messages in those
  recordings stay closed.
- **Meeting with a wrong clock.** The meeting address depends on the time.
  Contacts side by side tell each other their clocks and meet however far
  apart these are, a link works whatever the clocks say, and the chat warns
  when the clocks differ. One case is left: a clock went wrong while Min was
  not running and the phone was restarted, and the two of you are connected
  only over the internet. Then messages wait until the clock is right again
  or you are side by side.
- **A connection always and everywhere.** Without the internet a message
  arrives only if there is a chain of phones between you, or you both end up
  nearby. Over the internet at least one node is needed.
- **A "collected from the node" mark.** "On a node" means the node accepted
  the message. Whether the recipient collected it, you learn from their
  answer.

Min is not released yet. Do not rely on it where a leak would be costly.

The full list of known limitations is in [SECURITY.md](../SECURITY.md).
