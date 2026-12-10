# Missions — "Someone will appreciate this."

A gamified chore app for couples, families and friends in a neon-sunset open-world-crime-game style. It's a website you add to your iPhone home screen (a PWA). Once added, it opens full-screen like a normal app.

**Try it first:** open `public/index.html` through any local web server. It starts in **demo mode**, where everything is stored on the device and you can switch between two made-up players (Alex and Sam) to try the whole flow.

## What it does
- **Missions:** a title, briefing, location (opens Maps), deadline, value in RP (respect points) and an optional reward. Every card says **"<NAME> WILL APPRECIATE THIS."** next to the sender's stylised portrait.
- **Flow:** you send a mission, they tap **Mission complete**, you tap **Mission passed** (or **Send back** with a note). They then get the full-screen **MISSION PASSED / Respect +X** moment.
- **Late = half RP.** Each overdue mission adds a ★ to their *wanted level*.
- **Career:** 10 ranks (Fresh Out → Legend of the Coast), a progress bar, a crew leaderboard and a mission log.
- **Rewards:** they tap **Cash in** and you tap **Delivered** once you've paid up.
- **Calendar (optional, everyone's own choice):** in Settings you can pick Google Calendar, Fantastical or Apple Calendar (.ics). Each mission then gets an "Add to calendar" button with a 1-hour reminder.
- **Characters:** **Create your character** (in the first-run intro or Settings). Pick a selfie and the phone cuts you out of the background, paints you in a comic/loading-screen style with ink outlines and puts you in front of a neon sunset with palm trees. You see a preview and can keep it or try another photo. All of this happens on the phone (MediaPipe selfie segmentation, bundled in `public/vendor/mediapipe`, Apache-2.0). Only the finished picture is saved to your private database. The first character takes a few seconds because the phone downloads the ~10 MB cut-out engine once.
- **Crews:** private groups such as "Alex & Sam", "Sisters" or "Friends". You can be in as many crews as you like and switch between them at the top of the screen. Only a crew's members can see its missions; the database rules enforce this. Each crew has its own invite link, leaderboard and points, can be renamed, and you can leave it. Up to 25 people per crew.
- **Your own quick picks & rewards:** add them with emoji in Settings, or tap "⭐ Save as quick pick" / "⭐ Save as reward" while writing a mission. You can hide the built-in suggestions.
- Anyone in a crew can give missions to anyone else in that crew.
- **Demo:** add `?demo` to the address to try the app with made-up data.

## Go live with your own Firebase project (~15 minutes, free)

You need a free Firebase project. Firebase is Google's service for the sign-in and the shared live database.

1. **Create the project:** go to https://console.firebase.google.com, choose **Add project**, give it a name (e.g. `my-missions`) and turn Analytics off.
2. **Add a web app:** on the project overview, click the **</>** (Web) icon, register it, and copy the `firebaseConfig` values into `public/firebase-config.js`.
3. **Turn on Google sign-in:** go to **Build → Authentication → Get started → Sign-in method → Google → Enable**.
   Also turn on **Email/Password** there (first switch only, not "Email link"). People whose Google account can't be used, for example a work account, then sign up with email and a password.
4. **Create the database:** go to **Build → Firestore Database → Create database** and choose **production mode** in a region near you (e.g. `eur3`).
5. **Deploy** (on a computer with Node.js installed):
   ```bash
   npm install -g firebase-tools
   firebase login
   firebase use --add          # pick your project
   firebase deploy             # uploads the app + the security rules
   ```
   This gives you a URL like `https://my-missions.firebaseapp.com`.
6. **On your iPhone:** open that URL in **Safari**, sign in, choose **Create crew**, then go to **Settings → Send invite link** and send it to the people you want in your crew.
7. **On their phones:** they open the link in Safari and sign in (Google or email), which puts them in your crew. Then they tap **Share → Add to Home Screen**. You do the same on your phone.

> Tip: open the app at the `…firebaseapp.com` address rather than `…web.app`. Google sign-in on iPhone is most reliable when the address matches `authDomain`.

## Privacy and security
- **Private missions (end-to-end encryption), fully automatic:** mission names, briefings, places, rewards, "send back" notes, shop items and crew names are encrypted on the phone (AES-GCM 256) before they're saved, so the database, and whoever runs it, only sees gibberish. Every crew is encrypted, including older ones (switched on automatically the first time a member opens the new version).
- **How phones get the key:** every phone makes its own key pair; the private half never leaves the phone. A phone posts its public half to the crew, and any crew-mate's phone that has the crew key hands it over, encrypted for that phone, as soon as its app is open. So joining with the invite link, or getting a new phone, needs no extra step: at most you briefly see "Getting the key…" until someone in the crew opens the app. The crew panel (tap the crew name at the top) lists which phones have the key. (The invite link also carries the key after the `#`, a part of a link browsers never send to a server, so people who join with it can read missions straight away.)
- The texts are only lost if every phone in the crew loses its data at once.
- Trust note: whoever controls the app's code or the database could in theory add a fake "phone" to a crew; new phones show up in the crew panel for everyone to see.
- **Not encrypted** (the app needs it to work): who gave a mission to whom, points, deadlines, status, display names and portraits.
- Only a crew's members can read its data, including the crew itself (see `firestore.rules`). Your crew list and quick picks are private to you; other people can only look up your display name and portrait.
- The invite code is a long random ID. Up to 25 people per crew.

## Data diet
The app never downloads a crew's whole history. It keeps live only open missions, missions passed in the last 45 days, rewards not yet delivered, open/recent shop purchases and the shop. Running totals (RP, spent, streaks, achievements) live in the crew document; older missions load on demand in Career. Firestore keeps an offline copy on the phone, so reopening the app only fetches what changed, and portraits are downloaded once per change and kept on the phone.

## Possible next steps
- **Automatic calendar sync** (a subscribable calendar feed instead of one-tap adds). This needs a small server function.

*A fan-made chore game, not affiliated with any game publisher.*
