require('dotenv').config();

const express = require('express');
const mongoose = require('mongoose');
const session = require('express-session');
const { MongoStore } = require('connect-mongo');
const path = require('path');
const passport = require('passport');
const GoogleStrategy = require('passport-google-oauth20').Strategy;
const cors = require('cors');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const multer = require('multer');
const cloudinary = require('cloudinary').v2;

const User = require('./models/User');
const Pin = require('./models/Pin');

const IS_PROD = process.env.NODE_ENV === 'production';

// ─── Required settings ───────────────────────────────────────────────────
// Refuse to start without them rather than run half-configured. In production
// the session secret must also be long, since it signs every login cookie.
const REQUIRED_ENV = [
  'MONGODB_URI', 'SESSION_SECRET', 'GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET',
  'CLOUDINARY_CLOUD_NAME', 'CLOUDINARY_API_KEY', 'CLOUDINARY_API_SECRET',
];
const missingEnv = REQUIRED_ENV.filter((k) => !process.env[k]);
if (IS_PROD && !process.env.SERVER_URL) missingEnv.push('SERVER_URL');
if (missingEnv.length) {
  console.error('✗ missing settings:', missingEnv.join(', '));
  process.exit(1);
}
if (IS_PROD && process.env.SESSION_SECRET.length < 32) {
  console.error('✗ SESSION_SECRET must be at least 32 characters in production');
  process.exit(1);
}

const app = express();
const PORT = process.env.PORT || 3000;
const SERVER_URL = process.env.SERVER_URL || `http://localhost:${PORT}`;
// The pages are served by this same server (see "Frontend" below), so by default
// the client is this server. Set CLIENT_URL only when the pages are served from
// somewhere else, e.g. Live Server on http://localhost:5500 during development.
const CLIENT_URL = process.env.CLIENT_URL || SERVER_URL;

// ─── Database ────────────────────────────────────────────────────────────
// One connection pool per server instance, shared by the app and the login
// sessions. On Vercel each instance is reused for many requests, and several
// can run at once, so the pool is kept small to stay well under Atlas's
// free-tier connection limit.
const dbReady = mongoose.connect(process.env.MONGODB_URI, { maxPoolSize: 10 });
dbReady
  .then(() => console.log('✓ MongoDB connected'))
  .catch((err) => {
    console.error('✗ MongoDB connection error:', err.message);
    process.exit(1);
  });

// ─── Cloudinary ──────────────────────────────────────────────────────────
cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET,
});

// Free up Cloudinary storage when photos stop being used. Routes await this
// before replying: on Vercel, work left running after the reply may never finish. Called with the
// URLs that just left a user's own data (removed from a trip, a deleted pin,
// a replaced avatar). A photo is deleted only if it's in this app's folder on
// our Cloudinary account and nothing in the database still points at it, so
// copying someone else's photo URL into your trip and removing it can't
// delete their photo.
const CLOUD_PREFIX = `https://res.cloudinary.com/${process.env.CLOUDINARY_CLOUD_NAME}/image/upload/`;
function cloudinaryPublicId(url) {
  if (typeof url !== 'string' || !url.startsWith(CLOUD_PREFIX)) return null;
  // .../image/upload/[transforms/][v123/]postcards/abc.jpg → postcards/abc
  const m = url.slice(CLOUD_PREFIX.length).match(/(?:^|\/)(postcards\/[^?#]+?)(?:\.[a-z0-9]+)?(?:[?#].*)?$/i);
  return m ? m[1] : null;
}
async function releasePhotos(urls) {
  for (const url of new Set(urls)) {
    const publicId = cloudinaryPublicId(url);
    if (!publicId) continue;
    try {
      const stillUsed =
        (await Pin.exists({ 'trips.photos': url })) || (await User.exists({ avatar: url }));
      if (stillUsed) continue;
      await cloudinary.uploader.destroy(publicId, { resource_type: 'image', invalidate: true });
    } catch (err) {
      console.error('cloudinary cleanup failed for', publicId, err.message);
    }
  }
}
const tripPhotos = (trips) => (trips || []).flatMap((t) => t.photos || []);

// ─── Core middleware ─────────────────────────────────────────────────────
// Security headers. The content security policy lists every outside source the
// pages use; anything else (an injected script, a call to some other server)
// is blocked by the browser. Inline scripts are allowed because the pages are
// written with them, so escaping user data remains the main XSS defence.
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'", 'https://unpkg.com'],
        scriptSrcAttr: ["'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'", 'https://unpkg.com', 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com'],
        imgSrc: [
          "'self'", 'data:', 'blob:',
          'https://res.cloudinary.com',        // trip photos and avatars
          'https://*.googleusercontent.com',   // Google profile pictures
          'https://server.arcgisonline.com',   // map tiles
          'https://unpkg.com',                 // Leaflet's marker images
        ],
        connectSrc: [
          "'self'",
          'https://nominatim.openstreetmap.org', // place search
          'https://raw.githubusercontent.com',   // country / state outlines
        ],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],             // no embedding in other sites
        upgradeInsecureRequests: IS_PROD ? [] : null,
      },
    },
    // Cloudinary and Google images are cross-origin; don't block them.
    crossOriginEmbedderPolicy: false,
    crossOriginResourcePolicy: { policy: 'same-site' },
    // HTTPS-only for a year, once deployed (browsers ignore it on http://localhost).
    strictTransportSecurity: IS_PROD ? { maxAge: 31536000 } : false,
  })
);

// Rate limits per IP address: generous for normal use, tight enough to stop
// someone hammering logins, uploads or user search.
const limiter = (windowMinutes, max) =>
  rateLimit({
    windowMs: windowMinutes * 60 * 1000,
    limit: max,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    message: { error: 'too many requests, try again in a bit' },
  });
app.use('/auth', limiter(15, 40));
app.use('/api/photos', limiter(60, 120));
app.use('/api/users/search', limiter(15, 120));
app.use('/api', limiter(15, 1500));

// CORS is only needed when the pages come from another origin (Live Server in
// development). It must allow credentials so the session cookie is sent on fetch().
const CLIENT_ORIGIN = new URL(CLIENT_URL).origin;
const SERVER_ORIGIN = new URL(SERVER_URL).origin;
if (CLIENT_ORIGIN !== SERVER_ORIGIN) {
  app.use(cors({ origin: CLIENT_ORIGIN, credentials: true }));
}
app.use(express.json({ limit: '2mb' }));

// Behind a proxy in production (e.g. Render/Heroku) this lets secure cookies work.
app.set('trust proxy', 1);

// Sessions live in MongoDB, so logins survive restarts, redeploys and the
// free-tier host sleeping. Expired sessions are cleaned up automatically.
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days
// Pages and API on one site (the normal setup, and localhost:5500 → :3000,
// since ports don't count) can use a 'lax' cookie. Only a frontend on a
// different site needs 'none', which browsers increasingly block.
const CROSS_SITE =
  new URL(CLIENT_URL).hostname !== new URL(SERVER_URL).hostname;

app.use(
  session({
    name: 'postcards.sid',
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    store: MongoStore.create({
      clientPromise: dbReady.then((m) => m.connection.getClient()),
      collectionName: 'sessions',
      ttl: SESSION_TTL_SECONDS,
      touchAfter: 24 * 60 * 60, // rewrite an unchanged session at most once a day
    }),
    cookie: {
      httpOnly: true,
      sameSite: CROSS_SITE && IS_PROD ? 'none' : 'lax',
      secure: IS_PROD,
      maxAge: SESSION_TTL_SECONDS * 1000,
    },
  })
);

app.use(passport.initialize());
app.use(passport.session());

// ─── Frontend ────────────────────────────────────────────────────────────
// Serve the pages from this server so the app is one site (no third-party
// cookies, no cross-origin setup). Only these files are served: never the
// project folder itself, which holds server code and .env.
// Each path is written out in full (not built in a loop) so Vercel's bundler
// can see these files and include them with the server.
const PAGE_FILES = {
  '/': path.join(__dirname, 'index.html'),
  '/index.html': path.join(__dirname, 'index.html'),
  '/postcards.html': path.join(__dirname, 'postcards.html'),
  '/profile.html': path.join(__dirname, 'profile.html'),
  '/social.html': path.join(__dirname, 'social.html'),
};
Object.entries(PAGE_FILES).forEach(([route, file]) => {
  app.get(route, (req, res) => res.sendFile(file));
});
// The site icon (favicon). Only the icons folder is exposed, read-only.
app.use('/icons', express.static(path.join(__dirname, 'icons'), { maxAge: '7d', index: false }));
app.get('/favicon.ico', (req, res) => res.sendFile(path.join(__dirname, 'icons', 'favicon.ico')));

// ─── Passport / Google OAuth ─────────────────────────────────────────────
passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser(async (id, done) => {
  try {
    const user = await User.findById(id);
    done(null, user);
  } catch (err) {
    done(err);
  }
});

passport.use(
  new GoogleStrategy(
    {
      clientID: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackURL: `${SERVER_URL}/auth/google/callback`,
      // A random value is stored in the session and checked when Google sends
      // the user back, so a login can't be started from someone else's site
      // (which could sign you into the attacker's account).
      state: true,
    },
    async (accessToken, refreshToken, profile, done) => {
      try {
        let user = await User.findOne({ googleId: profile.id });
        if (!user) {
          user = await User.create({
            googleId: profile.id,
            email: profile.emails?.[0]?.value || '',
            displayName: profile.displayName || '',
            profilePic: profile.photos?.[0]?.value || '',
          });
        }
        done(null, user);
      } catch (err) {
        done(err);
      }
    }
  )
);

// ─── Auth routes ─────────────────────────────────────────────────────────
app.get(
  '/auth/google',
  passport.authenticate('google', { scope: ['profile', 'email'] })
);

app.get(
  '/auth/google/callback',
  passport.authenticate('google', {
    failureRedirect: `${CLIENT_URL}/index.html?login=failed`,
  }),
  (req, res) => res.redirect(`${CLIENT_URL}/index.html`)
);

app.get('/auth/logout', (req, res) => {
  req.logout((err) => {
    if (err) return res.redirect(`${CLIENT_URL}/index.html`);
    req.session.destroy(() => {
      res.clearCookie('postcards.sid');
      res.redirect(`${CLIENT_URL}/index.html`);
    });
  });
});

// ─── Auth guard for all /api/* routes ────────────────────────────────────
function ensureAuth(req, res, next) {
  if (req.isAuthenticated && req.isAuthenticated()) return next();
  return res.status(401).json({ error: 'unauthorized' });
}

// Small wrapper so thrown errors in async handlers become 500s instead of hangs.
const asyncH = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function sanitizeUser(u) {
  if (!u) return null;
  return {
    id: u.id,
    googleId: u.googleId,
    email: u.email,
    displayName: u.displayName,
    profilePic: u.profilePic,
    avatar: u.avatar,
    bio: u.bio,
    socials: u.socials,
    top5: u.top5,
    bucket: u.bucket,
    followersCount: (u.followers || []).length,
    followingCount: (u.following || []).length,
    isPrivate: u.isPrivate !== false,
    followRequestsCount: (u.followRequests || []).length,
    createdAt: u.createdAt,
  };
}

// ─── Visibility ──────────────────────────────────────────────────────────
// A profile and its pins are visible to its owner, to anyone (logged in) when
// the account is public, and to approved followers when it's private.
const idIn = (list, id) => (list || []).some((x) => x.toString() === String(id));
function canView(viewer, target) {
  if (!viewer || !target) return false;
  if (viewer.id === target.id) return true;
  if (target.isPrivate === false) return true;
  return idIn(target.followers, viewer.id);
}
// The follow relationship from the viewer's side, for follow buttons.
function followState(viewer, target) {
  return {
    isFollowing: idIn(target.followers, viewer.id),
    requested: idIn(target.followRequests, viewer.id),
  };
}

// ─── Input cleaning ──────────────────────────────────────────────────────
// Everything a user saves can be shown to other users, so the server only
// keeps values of the expected type and size, and only safe URLs.
const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const intIn = (v, min, max) => {
  const n = Math.round(Number(v));
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : min;
};
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);

// Images: https only (Cloudinary, Google avatars), or an inline raster image.
const DATA_IMAGE = /^data:image\/(jpeg|png|webp|gif);base64,[a-z0-9+/=]+$/i;
function cleanImageUrl(v) {
  if (typeof v !== 'string') return '';
  v = v.trim();
  if (!v) return '';
  if (DATA_IMAGE.test(v)) return v;
  try {
    const u = new URL(v);
    return u.protocol === 'https:' && v.length <= 1000 ? u.href : '';
  } catch {
    return '';
  }
}
// Profile links: http(s) only, so no javascript: links. A bare
// "instagram.com/you" gets https:// added.
function cleanLinkUrl(v) {
  if (typeof v !== 'string') return '';
  v = v.trim();
  if (!v) return '';
  if (!/^[a-z][a-z0-9+.-]*:/i.test(v)) v = 'https://' + v;
  try {
    const u = new URL(v);
    return (u.protocol === 'https:' || u.protocol === 'http:') && v.length <= 500 ? u.href : '';
  } catch {
    return '';
  }
}
const cleanList = (v, max, fn) => (Array.isArray(v) ? v.slice(0, max).map(fn) : []);

function cleanTrip(t) {
  t = t && typeof t === 'object' ? t : {};
  return {
    id: str(t.id, 64),
    startDate: str(t.startDate, 32),
    endDate: str(t.endDate, 32),
    photos: cleanList(t.photos, 10, cleanImageUrl).filter(Boolean),
    restaurants: str(t.restaurants, 2000),
    attractions: str(t.attractions, 2000),
    notes: str(t.notes, 4000),
    postedAt: t.postedAt, // stampTrips decides the real value
  };
}

function escapeRegex(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// What other people may see of a user's profile: no email, no Google id,
// and no pending-request count.
function publicUser(u) {
  const { email, googleId, followRequestsCount, ...rest } = sanitizeUser(u);
  return rest;
}
// What someone who can't see a private profile gets: enough to recognise the
// person and ask to follow them, nothing about their travels.
function lockedUser(u) {
  return {
    id: u.id,
    displayName: u.displayName,
    avatar: u.avatar,
    profilePic: u.profilePic,
    isPrivate: true,
    followersCount: (u.followers || []).length,
    followingCount: (u.following || []).length,
    locked: true,
  };
}

// Minimal public info for list views (followers/following, search).
function publicMini(u) {
  return {
    id: u.id,
    displayName: u.displayName,
    avatar: u.avatar,
    profilePic: u.profilePic,
  };
}

// Trip ids are made in the browser as trip_<milliseconds>_<random>, so they
// carry the moment the trip was created: a fallback for trips saved before
// postedAt existed.
function tripIdTime(id) {
  const m = /^trip_(\d{12,14})_/.exec(String(id || ''));
  return m ? new Date(Number(m[1])) : null;
}
const postedTime = (t) => t.postedAt || tripIdTime(t.id);

// Keep each trip's postedAt authoritative on the server: a trip that already
// existed (matched by its client id) keeps its time, a brand-new trip is
// stamped "now". Whatever the client sends is ignored.
function stampTrips(incomingTrips, existingTrips = []) {
  const existing = new Map((existingTrips || []).map((t) => [t.id, t]));
  return (incomingTrips || []).map((t) => ({
    ...t,
    postedAt: existing.has(t.id) ? postedTime(existing.get(t.id)) || undefined : new Date(),
  }));
}

// ─── Current user ────────────────────────────────────────────────────────
app.get('/api/me', ensureAuth, (req, res) => {
  res.json(sanitizeUser(req.user));
});

// Update editable profile fields (never googleId/email).
app.put(
  '/api/me',
  ensureAuth,
  asyncH(async (req, res) => {
    const b = req.body || {};
    const update = {};
    if ('displayName' in b) update.displayName = str(b.displayName, 80);
    if ('bio' in b) update.bio = str(b.bio, 300);
    if ('isPrivate' in b) update.isPrivate = b.isPrivate !== false;
    if ('avatar' in b) update.avatar = cleanImageUrl(b.avatar);
    if ('socials' in b) {
      const so = b.socials && typeof b.socials === 'object' ? b.socials : {};
      update.socials = {
        instagram: cleanLinkUrl(so.instagram),
        twitter: cleanLinkUrl(so.twitter),
        linkedin: cleanLinkUrl(so.linkedin),
      };
    }
    if ('top5' in b) {
      update.top5 = cleanList(b.top5, 5, (t) => ({
        pinId: str(t && t.pinId, 64),
        tripId: str(t && t.tripId, 64),
        photoIndex: intIn(t && t.photoIndex, 0, 9),
      }));
    }
    if ('bucket' in b) {
      update.bucket = cleanList(b.bucket, 5, (x) => ({
        city: str(x && x.city, 80),
        country: str(x && x.country, 80),
        why: str(x && x.why, 200),
      }));
    }
    const oldAvatar = req.user.avatar;
    // Going public: anyone waiting for approval is let in, since anyone can now see.
    if (update.isPrivate === false && (req.user.followRequests || []).length) {
      const pending = req.user.followRequests;
      update.$addToSet = { followers: { $each: pending } };
      update.followRequests = [];
      await User.updateMany({ _id: { $in: pending } }, { $addToSet: { following: req.user._id } });
    }
    const user = await User.findByIdAndUpdate(req.user.id, update, { returnDocument: 'after' });
    if (oldAvatar && oldAvatar !== user.avatar) await releasePhotos([oldAvatar]);
    res.json(sanitizeUser(user));
  })
);

// ─── Pins ────────────────────────────────────────────────────────────────
app.get(
  '/api/pins',
  ensureAuth,
  asyncH(async (req, res) => {
    const pins = await Pin.find({ userId: req.user.id }).sort({ createdAt: 1 });
    res.json(pins);
  })
);

app.post(
  '/api/pins',
  ensureAuth,
  asyncH(async (req, res) => {
    const { name, country, shadedAs, lat, lng, trips } = req.body || {};
    const pin = await Pin.create({
      userId: req.user.id,
      name: str(name, 120),
      country: str(country, 120),
      shadedAs: str(shadedAs, 120),
      lat: num(lat),
      lng: num(lng),
      trips: stampTrips(cleanList(trips, 100, cleanTrip)),
    });
    res.status(201).json(pin);
  })
);

app.put(
  '/api/pins/:id',
  ensureAuth,
  asyncH(async (req, res) => {
    const pin = await Pin.findOne({ _id: req.params.id, userId: req.user.id });
    if (!pin) return res.status(404).json({ error: 'pin not found' });

    const { name, country, shadedAs, lat, lng, trips } = req.body || {};
    if (name !== undefined) pin.name = str(name, 120);
    if (country !== undefined) pin.country = str(country, 120);
    if (shadedAs !== undefined) pin.shadedAs = str(shadedAs, 120);
    if (num(lat) !== undefined) pin.lat = lat;
    if (num(lng) !== undefined) pin.lng = lng;
    const before = tripPhotos(pin.trips);
    if (trips !== undefined) pin.trips = stampTrips(cleanList(trips, 100, cleanTrip), pin.trips);

    await pin.save();
    const kept = new Set(tripPhotos(pin.trips));
    await releasePhotos(before.filter((u) => !kept.has(u)));
    res.json(pin);
  })
);

app.delete(
  '/api/pins/:id',
  ensureAuth,
  asyncH(async (req, res) => {
    const removed = await Pin.findOneAndDelete({
      _id: req.params.id,
      userId: req.user.id,
    });
    if (!removed) return res.status(404).json({ error: 'pin not found' });
    await releasePhotos(tripPhotos(removed.trips));
    res.status(204).end();
  })
);

// ─── Photo upload ────────────────────────────────────────────────────────
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 4 * 1024 * 1024, files: 1 }, // 4 MB, one at a time (Vercel caps requests at 4.5 MB)
  // images only (Cloudinary also rejects non-images, this just fails earlier)
  fileFilter: (req, file, cb) => cb(null, /^image\/(jpeg|png|webp|gif|heic|heif)$/.test(file.mimetype)),
});

app.post(
  '/api/photos',
  ensureAuth,
  upload.single('photo'),
  asyncH(async (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'no file uploaded' });

    const result = await new Promise((resolve, reject) => {
      const stream = cloudinary.uploader.upload_stream(
        { folder: 'postcards', resource_type: 'image' },
        (err, uploaded) => (err ? reject(err) : resolve(uploaded))
      );
      stream.end(req.file.buffer);
    });

    res.json({ url: result.secure_url, publicId: result.public_id });
  })
);

// ─── Social: search, public profiles, follow, feed ───────────────────────

// Search other users by name. Emails are never searched or returned, so
// nobody can list other people's addresses.
app.get(
  '/api/users/search',
  ensureAuth,
  asyncH(async (req, res) => {
    const q = str(req.query.q, 60);
    if (q.length < 2) return res.json([]);
    const rx = new RegExp(escapeRegex(q), 'i');
    const users = await User.find({ displayName: rx, _id: { $ne: req.user.id } }).limit(20);
    res.json(
      users.map((u) => ({
        id: u.id,
        displayName: u.displayName,
        avatar: u.avatar,
        profilePic: u.profilePic,
        followersCount: (u.followers || []).length,
        isPrivate: u.isPrivate !== false,
        ...followState(req.user, u),
      }))
    );
  })
);

// Public view of a single user's profile.
app.get(
  '/api/users/:id',
  ensureAuth,
  asyncH(async (req, res) => {
    const u = await User.findById(req.params.id);
    if (!u) return res.status(404).json({ error: 'user not found' });
    const isSelf = u.id === req.user.id;
    const body = isSelf ? sanitizeUser(u) : canView(req.user, u) ? publicUser(u) : lockedUser(u);
    res.json({ ...body, isSelf, ...followState(req.user, u) });
  })
);

// A user's pins (used to render their profile: top 5, stamps, year in review),
// for anyone allowed to see that profile.
app.get(
  '/api/users/:id/pins',
  ensureAuth,
  asyncH(async (req, res) => {
    const target = await User.findById(req.params.id).select('isPrivate followers');
    if (!target) return res.status(404).json({ error: 'user not found' });
    if (!canView(req.user, target)) return res.status(403).json({ error: 'private account' });
    const pins = await Pin.find({ userId: req.params.id }).sort({ createdAt: 1 });
    res.json(pins);
  })
);

// Who follows this user.
app.get(
  '/api/users/:id/followers',
  ensureAuth,
  asyncH(async (req, res) => {
    const u = await User.findById(req.params.id).populate('followers', 'displayName avatar profilePic');
    if (!u) return res.status(404).json({ error: 'user not found' });
    // followers are populated here, so compare ids rather than calling canView
    const allowed = u.id === req.user.id || u.isPrivate === false ||
      (u.followers || []).some((f) => (f._id || f).toString() === req.user.id);
    if (!allowed) return res.status(403).json({ error: 'private account' });
    res.json((u.followers || []).map(publicMini));
  })
);

// Who this user follows.
app.get(
  '/api/users/:id/following',
  ensureAuth,
  asyncH(async (req, res) => {
    const u = await User.findById(req.params.id).populate('following', 'displayName avatar profilePic');
    if (!u) return res.status(404).json({ error: 'user not found' });
    // followers are populated here, so compare ids rather than calling canView
    const allowed = u.id === req.user.id || u.isPrivate === false ||
      (u.followers || []).some((f) => (f._id || f).toString() === req.user.id);
    if (!allowed) return res.status(403).json({ error: 'private account' });
    res.json((u.following || []).map(publicMini));
  })
);

// Follow a user.
app.post(
  '/api/follow/:id',
  ensureAuth,
  asyncH(async (req, res) => {
    const targetId = req.params.id;
    if (targetId === req.user.id) return res.status(400).json({ error: "can't follow yourself" });
    const target = await User.findById(targetId);
    if (!target) return res.status(404).json({ error: 'user not found' });
    if (idIn(target.followers, req.user.id)) return res.json({ following: true, requested: false });
    // Private accounts get a request to approve; public ones are followed right away.
    if (target.isPrivate !== false) {
      await User.updateOne({ _id: target._id }, { $addToSet: { followRequests: req.user._id } });
      return res.json({ following: false, requested: true });
    }
    await User.updateOne({ _id: req.user.id }, { $addToSet: { following: target._id } });
    await User.updateOne({ _id: target._id }, { $addToSet: { followers: req.user._id } });
    res.json({ following: true, requested: false });
  })
);

// Unfollow a user, or cancel a pending follow request.
app.delete(
  '/api/follow/:id',
  ensureAuth,
  asyncH(async (req, res) => {
    const targetId = req.params.id;
    await User.updateOne({ _id: req.user.id }, { $pull: { following: targetId } });
    await User.updateOne(
      { _id: targetId },
      { $pull: { followers: req.user.id, followRequests: req.user.id } }
    );
    res.json({ following: false, requested: false });
  })
);

// ─── Follow requests (for private accounts) ──────────────────────────────
// People waiting for me to approve them.
app.get(
  '/api/follow-requests',
  ensureAuth,
  asyncH(async (req, res) => {
    const me = await User.findById(req.user.id).populate('followRequests', 'displayName avatar profilePic');
    res.json((me.followRequests || []).map(publicMini));
  })
);

app.post(
  '/api/follow-requests/:id/accept',
  ensureAuth,
  asyncH(async (req, res) => {
    const requesterId = req.params.id;
    if (!idIn(req.user.followRequests, requesterId)) {
      return res.status(404).json({ error: 'no such request' });
    }
    await User.updateOne(
      { _id: req.user.id },
      { $pull: { followRequests: requesterId }, $addToSet: { followers: requesterId } }
    );
    await User.updateOne({ _id: requesterId }, { $addToSet: { following: req.user._id } });
    res.json({ accepted: true });
  })
);

app.post(
  '/api/follow-requests/:id/decline',
  ensureAuth,
  asyncH(async (req, res) => {
    await User.updateOne({ _id: req.user.id }, { $pull: { followRequests: req.params.id } });
    res.json({ declined: true });
  })
);

// Remove someone from my followers (they lose access if I'm private).
app.delete(
  '/api/followers/:id',
  ensureAuth,
  asyncH(async (req, res) => {
    const followerId = req.params.id;
    await User.updateOne({ _id: req.user.id }, { $pull: { followers: followerId } });
    await User.updateOne({ _id: followerId }, { $pull: { following: req.user.id } });
    res.json({ removed: true });
  })
);

// The mailbox feed: recent postcards (trips posted in the last 30 days) from
// everyone the current user follows, newest first.
app.get(
  '/api/feed',
  ensureAuth,
  asyncH(async (req, res) => {
    const following = req.user.following || [];
    if (!following.length) return res.json([]);

    const cutoff = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
    const authors = await User.find({ _id: { $in: following } }).select(
      'displayName avatar profilePic'
    );
    const authorMap = {};
    authors.forEach((a) => { authorMap[a.id] = a; });

    const pins = await Pin.find({ userId: { $in: following } }).lean();
    const entries = [];
    pins.forEach((p) => {
      const a = authorMap[p.userId.toString()];
      if (!a) return;
      (p.trips || []).forEach((t) => {
        const posted = postedTime(t);
        if (posted && new Date(posted) >= cutoff) {
          entries.push({
            author: {
              id: a.id,
              name: a.displayName,
              avatar: a.avatar || a.profilePic || '',
            },
            pinId: p._id.toString(),
            city: p.name,
            country: p.country,
            trip: { ...t, postedAt: posted },
            postedAt: posted,
          });
        }
      });
    });
    entries.sort((x, y) => new Date(y.postedAt) - new Date(x.postedAt));
    res.json(entries);
  })
);

// ─── Error handler ───────────────────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error(err);
  // Invalid ObjectId etc.
  if (err.name === 'CastError') return res.status(400).json({ error: 'bad id' });
  if (err instanceof multer.MulterError) return res.status(400).json({ error: 'upload rejected' });
  // OAuth failures (e.g. a bad or missing state value) go back to the login page
  if (req.path.startsWith('/auth/')) return res.redirect(`${CLIENT_URL}/index.html?login=failed`);
  res.status(500).json({ error: 'server error' });
});

// Run directly (`node server.js`, as on Render and locally): start listening.
// On Vercel the app is imported instead, and Vercel handles the requests.
if (require.main === module) {
  app.listen(PORT, () => console.log(`✓ API running on ${SERVER_URL}`));
}
module.exports = app;
