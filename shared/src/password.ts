/**
 * Local password strength auditor.
 *
 * WHY THIS LIVES IN `shared` AND IS CALLED BY THE RENDERER DIRECTLY
 *
 * The obvious design is an IPC channel: renderer sends the password, main
 * process returns a score. That design is wrong here. It would put the user's
 * password - the secret they are trying to check - onto the process boundary,
 * where it is serialised, held in main-process memory, and one careless
 * `logger.info` away from a log file. There is no reason to move a pure
 * function's input across a trust boundary to compute a pure function.
 *
 * So `auditPassword` has no IPC channel at all. It is imported by the renderer,
 * runs in renderer memory, and the password never leaves that process. The
 * trade-off is honest and stated here rather than hidden: the algorithm is
 * shipped in the renderer bundle, so someone reading the bundle can read the
 * scoring rules. That is not a secret - it is a published heuristic - while
 * the password is.
 *
 * WHAT THE NUMBERS MEAN
 *
 * This is a heuristic model of how guessable a password is, not a measurement.
 * It scores the same way a cracking tool reasons: segment the string, price
 * each segment at what it costs an attacker to enumerate, add the bits for the
 * patterns an attacker will also try (capitalisation, leet substitutions).
 *
 * Two crack-time figures are reported rather than one, because a single number
 * would be a lie by omission: the same password is trivial against an unsalted
 * MD5 dump and expensive against bcrypt. Both rates are stated in the output.
 *
 * It never sends anything anywhere, never reads a list off the network, and
 * never stores the password. A breach list check would require uploading the
 * password, which defeats the point of a local-first application.
 */

/** Something worth changing. Ordered most to least important by the caller. */
export interface PasswordIssue {
  /** Stable key, so the UI can attach its own wording without string-matching. */
  id: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  title: string;
  detail: string;
  /** What to do about it, or null when there is nothing actionable to say. */
  fix: string | null;
}

export interface PasswordCrackTime {
  /** Seconds against a slow KDF (bcrypt/argon2, ~10k guesses/sec). */
  slowHashSeconds: number;
  /** Seconds against a fast unsalted hash on a GPU (~10^10 guesses/sec). */
  fastHashSeconds: number;
  /** The two rates, spelled out, so the figures above cannot be read as gospel. */
  assumption: string;
}

export interface PasswordAudit {
  /** Length in Unicode code points, not UTF-16 units - an emoji is one. */
  length: number;
  /** Estimated bits of entropy against an offline attacker. */
  entropyBits: number;
  /** 0 = very weak … 4 = excellent. */
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
  verdict: "replace" | "improve" | "acceptable";
  crackTime: PasswordCrackTime;
  issues: PasswordIssue[];
  /** What this password does well. Never empty for a good password. */
  strengths: string[];
  /** The password, or a whole word inside it, is on the common list. */
  isCommon: boolean;
}

// --- Lists -------------------------------------------------------------------
//
// Both lists are public knowledge - they are the shape of every published
// password-frequency ranking and ordinary English. Nothing here is derived
// from a breach corpus of Digital Guardian's, because Digital Guardian has none.

/**
 * Passwords that appear at the top of every published frequency ranking.
 *
 * Kept short on purpose: this is the list of things that are not passwords so
 * much as reflexes. Anything here makes the result a replacement, not a
 * tightening.
 */
const COMMON_PASSWORDS: readonly string[] = [
  "123456", "123456789", "qwerty", "password", "12345", "qwerty123", "1q2w3e",
  "12345678", "111111", "1234567890", "1234567", "000000", "123123", "abc123",
  "password1", "iloveyou", "1q2w3e4r5t", "00000000", "1234", "qwertyuiop",
  "654321", "555555", "7777777", "123321", "666666", "987654321", "1qaz2wsx",
  "qazwsx", "zaq12wsx", "1q2w3e4r", "qwerty1", "asdfghjkl", "zxcvbnm",
  "asdfgh", "password123", "admin", "administrator", "root", "toor", "guest",
  "letmein", "welcome", "welcome1", "monkey", "dragon", "sunshine", "princess",
  "football", "baseball", "superman", "batman", "trustno1", "master", "hello",
  "freedom", "whatever", "starwars", "login", "passw0rd", "p@ssw0rd",
  "p@ssword", "passwort", "motdepasse", "changeme", "default", "secret",
  "shadow", "michael", "jordan", "harley", "ranger", "hunter", "buster",
  "soccer", "hockey", "killer", "george", "sexy", "andrew", "charlie",
  "thomas", "robert", "daniel", "ashley", "jessica", "amanda", "jennifer",
  "computer", "internet", "samsung", "google", "facebook", "twitter",
  "linkedin", "amazon", "netflix", "spotify", "minecraft", "fortnite",
  "pokemon", "naruto", "anime", "gaming", "xbox", "playstation", "nintendo",
  "liverpool", "chelsea", "arsenal", "barcelona", "realmadrid", "juventus",
  "manchester", "iloveu", "ilovethis", "lovely", "babygirl", "babyboy",
  "sweetheart", "cocoachanel", "liverpool1", "chelsea1", "arsenal1",
  "manchesterunited", "123qwe", "qwe123", "asd123", "q1w2e3r4", "abcd1234",
  "aaaaaa", "abcdef", "abcabc", "test123", "testtest", "temp123", "user123",
  "hello123", "summer2024", "winter2024", "spring2024", "autumn2024",
  "summer2025", "winter2025", "football1", "cheese", "chocolate", "pepper",
  "flower", "butterfly", "diamond", "purple", "orange", "yellow", "rainbow",
  "january", "february", "december", "monday", "friday", "weekend",
  "PASSWORD", "QWERTY", "LETMEIN", "WELCOME", "ADMIN123", "ROOT123",
];

/**
 * Ordinary English words, for pricing dictionary segments.
 *
 * A password built from these is a passphrase, which is a good idea in
 * principle - but only if the words are not the ones everybody uses. Words in
 * `COMMON_PASSWORDS` are the reflexive ones; the rest are merely common.
 */
const COMMON_WORDS: readonly string[] = [
  "about", "above", "after", "again", "agent", "alarm", "alert", "alien",
  "alive", "allow", "alone", "alpha", "amber", "angel", "anger", "angle",
  "apple", "apply", "arctic", "arena", "argue", "armor", "arrow", "aside",
  "asset", "atlas", "avoid", "awake", "award", "badger", "baker", "balance",
  "ball", "banana", "banner", "basic", "beach", "bear", "beauty", "became",
  "become", "before", "begin", "behind", "below", "bench", "berry", "better",
  "beyond", "binary", "bird", "birthday", "bishop", "bitter", "black",
  "blade", "blame", "blank", "blast", "blaze", "blend", "bless", "blind",
  "block", "bloom", "board", "boat", "bolt", "bonus", "book", "boost",
  "border", "bottle", "bounce", "brain", "brave", "bread", "break", "brick",
  "bridge", "bright", "bring", "broad", "bronze", "brush", "bubble", "bucket",
  "buffer", "bundle", "burden", "butter", "button", "cabin", "cable", "cache",
  "camera", "candle", "candy", "canvas", "carbon", "cargo", "carpet", "carry",
  "castle", "catch", "cattle", "cause", "cedar", "chain", "chair", "chalk",
  "chance", "change", "charge", "charm", "chart", "chase", "cheese", "cherry",
  "chest", "chief", "child", "chill", "china", "choice", "choose", "church",
  "circle", "circus", "citizen", "city", "civil", "claim", "clap", "class",
  "clean", "clear", "climb", "clock", "clone", "close", "cloth", "cloud",
  "coach", "coast", "color", "comet", "comic", "common", "coral", "cotton",
  "couple", "course", "cousin", "cover", "crane", "crash", "cream", "create",
  "credit", "crisp", "crown", "crystal", "curve", "custom", "cycle", "daily",
  "dancer", "danger", "dawn", "decade", "decide", "deep", "deer", "degree",
  "delay", "delta", "dense", "depth", "desert", "design", "desk", "detail",
  "device", "diamond", "diesel", "differ", "dinner", "direct", "distant",
  "divide", "doctor", "dollar", "domain", "double", "dragon", "dream", "dress",
  "drift", "drink", "drive", "driver", "drop", "drought", "during", "eagle",
  "early", "earth", "easter", "edge", "effect", "eight", "elect", "elite",
  "empty", "enemy", "energy", "engine", "enough", "enter", "entry", "equal",
  "error", "escape", "estate", "event", "every", "exact", "exist", "extra",
  "fable", "factor", "fair", "faith", "false", "family", "famous", "farmer",
  "father", "fault", "feather", "fence", "ferry", "fever", "fiber", "field",
  "fifth", "fifty", "fight", "figure", "filter", "final", "first", "flame",
  "flash", "fleet", "flesh", "flight", "float", "flood", "floor", "flower",
  "fluid", "flush", "focus", "foggy", "follow", "force", "forest", "forget",
  "formal", "format", "forum", "found", "frame", "fresh", "friend", "froze",
  "fruit", "fuel", "fully", "funny", "future", "garden", "gather", "gauge",
  "gently", "ghost", "giant", "given", "glad", "glass", "globe", "glory",
  "going", "golden", "gospel", "grace", "grade", "grain", "grand", "grape",
  "grass", "great", "green", "greet", "ground", "group", "guard", "guess",
  "guest", "guide", "guild", "guitar", "habit", "hammer", "handle", "happy",
  "harbor", "hardly", "hazard", "health", "heart", "heavy", "hedge", "height",
  "helmet", "hidden", "history", "hobby", "hollow", "honest", "honey", "horse",
  "hotel", "house", "human", "hunger", "hunter", "hurdle", "ideal", "image",
  "index", "indoor", "infant", "inner", "input", "insult", "invalid", "iron",
  "island", "item", "ivory", "jacket", "jacket", "jungle", "junior", "karma",
  "kettle", "keyboard", "kitten", "knight", "label", "ladder", "lagoon",
  "lambda", "lamp", "language", "laptop", "large", "later", "laugh", "launch",
  "lawyer", "learn", "leather", "leave", "legal", "lemon", "letter", "level",
  "lever", "light", "limit", "linen", "lion", "liquid", "list", "little",
  "living", "local", "lock", "logic", "lonely", "long", "lookup", "loose",
  "lotus", "loud", "lucky", "lunch", "magic", "magnet", "mail", "major",
  "maker", "mammal", "manual", "marble", "margin", "marine", "marker",
  "market", "master", "matter", "matrix", "maybe", "mayor", "medal", "media",
  "medium", "melody", "member", "memory", "mental", "mentor", "menu", "mercy",
  "merge", "merit", "metal", "meter", "middle", "might", "milk", "million",
  "mineral", "minor", "minute", "mirror", "mobile", "modern", "modest",
  "moment", "monkey", "month", "morning", "mother", "motion", "motor",
  "mountain", "mouse", "movie", "muffin", "music", "mustard", "mutual",
  "myself", "mystery", "narrow", "nation", "native", "nature", "nearby",
  "nearly", "neat", "needle", "nerve", "never", "newest", "noble", "noise",
  "normal", "north", "noted", "novel", "nurse", "object", "obtain", "ocean",
  "offer", "office", "often", "olive", "onion", "online", "open", "option",
  "orange", "orbit", "order", "organ", "origin", "other", "outer", "owner",
  "oxygen", "packet", "paddle", "palace", "panel", "panic", "paper", "park",
  "party", "paste", "pattern", "peace", "pencil", "people", "period", "petal",
  "phase", "phone", "photo", "phrase", "piano", "picture", "pillar", "pilot",
  "pixel", "planet", "plant", "plate", "plaza", "pleased", "pocket", "poem",
  "point", "police", "policy", "pond", "popular", "portal", "portion",
  "poster", "potato", "powder", "power", "practice", "praise", "prepare",
  "present", "pretty", "primary", "printer", "prison", "private", "prize",
  "problem", "program", "project", "promise", "prompt", "proper", "proud",
  "public", "pudding", "pumpkin", "pupil", "purple", "pursue", "puzzle",
  "python", "quality", "quarter", "queen", "question", "quiet", "rabbit",
  "radio", "radius", "raise", "ranch", "rapid", "rather", "rating", "reach",
  "reader", "reason", "record", "rescue", "result", "retail", "return",
  "reveal", "reward", "rhythm", "ribbon", "rifle", "right", "rigid", "river",
  "road", "robot", "rocket", "roller", "roman", "roof", "room", "root",
  "rope", "round", "route", "royal", "ruler", "runner", "rural", "saddle",
  "safety", "sailor", "salad", "salary", "sample", "sandal", "satin", "sauce",
  "scale", "scare", "scarf", "scene", "school", "science", "screen", "script",
  "search", "season", "second", "secret", "section", "seed", "selfish",
  "senate", "sensor", "series", "serious", "serve", "setup", "seven", "shadow",
  "shallow", "shape", "share", "sharp", "sheep", "shell", "shield", "shine",
  "ship", "shirt", "shock", "shoot", "shore", "short", "shoulder", "shout",
  "sickle", "signal", "silence", "silver", "simple", "singer", "single",
  "sister", "sixty", "sketch", "skill", "skin", "skirt", "sky", "slender",
  "slice", "slide", "slight", "slope", "slow", "small", "smart", "smell",
  "smile", "smoke", "snake", "social", "socket", "soften", "soldier",
  "solid", "solve", "sorry", "sound", "south", "space", "spark", "speaker",
  "special", "speed", "spell", "spend", "spice", "spider", "spirit", "split",
  "spoke", "sport", "spray", "square", "stack", "stadium", "staff", "stage",
  "stair", "stamp", "stand", "star", "start", "state", "station", "stay",
  "steady", "steam", "steel", "steep", "stem", "step", "stereo", "stick",
  "still", "stock", "stone", "storm", "story", "stove", "strand", "stream",
  "street", "stress", "strict", "strike", "string", "strong", "studio",
  "study", "stunt", "style", "subject", "sudden", "sugar", "summer", "sunset",
  "super", "supply", "support", "surface", "surge", "survey", "swamp",
  "swear", "sweet", "swept", "swift", "swing", "sword", "symbol", "system",
  "table", "tackle", "talent", "target", "teacher", "team", "temple",
  "tender", "tennis", "terrible", "thank", "theater", "theme", "theory",
  "thirst", "thirty", "thorn", "those", "thread", "three", "throat", "thumb",
  "thunder", "ticket", "tiger", "tight", "timer", "tired", "title", "today",
  "toilet", "token", "tomato", "tongue", "tonight", "topic", "torch", "total",
  "touch", "toward", "tower", "track", "trade", "trail", "train", "trait",
  "transit", "travel", "treat", "trend", "trial", "tribe", "trick", "trigger",
  "trip", "trophy", "trouble", "truck", "trumpet", "trust", "truth", "tunnel",
  "twenty", "twice", "twist", "type", "typical", "uncle", "under", "union",
  "unique", "unless", "until", "upper", "urban", "useful", "usual", "vacant",
  "valley", "value", "vanish", "variable", "various", "vector", "velvet",
  "vendor", "venue", "verse", "victim", "victory", "video", "village",
  "vinegar", "vintage", "violent", "virtual", "visible", "vital", "vivid",
  "volume", "voyage", "wallet", "walnut", "wander", "warm", "warning",
  "wash", "watch", "water", "wave", "wealth", "weapon", "weather", "webcam",
  "welcome", "western", "whale", "wheat", "wheel", "where", "which", "while",
  "whisper", "white", "whole", "whose", "width", "window", "winter", "wisdom",
  "witness", "wolf", "wonder", "wood", "worker", "world", "worry", "worth",
  "wrist", "writer", "yellow", "yesterday", "youth", "zebra", "zombie",
];

/** Reverse-leet map, applied to the lowercased form before dictionary lookup. */
const LEET_MAP: Readonly<Record<string, string>> = {
  "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
  "9": "g", "@": "a", "$": "s", "!": "i", "+": "t",
};

/**
 * Keyboard adjacency walks, priced as one known pattern rather than as free
 * characters. `qwertyuiop` is nine characters of one keyboard's geometry.
 */
const KEYBOARD_WALKS: readonly string[] = [
  "qwertyuiop", "asdfghjkl", "zxcvbnm", "qwertzuiop", "azerty",
  "qwerty", "asdf", "zxcv", "1qaz2wsx", "qazwsx", "zaq12wsx", "1q2w3e4r5t",
  "qweasd", "qweasdzxc", "poiuytrewq", "lkjhgfdsa", "mnbvcxz",
  "1234567890", "0987654321", "123456789", "987654321",
];

const LIST_BITS = Math.log2(COMMON_PASSWORDS.length); // ~6.4
const WORD_BITS = Math.log2(COMMON_WORDS.length); // ~9.2
const WALK_BITS = Math.log2(KEYBOARD_WALKS.length); // ~4.4

const WORD_SET = new Set(COMMON_WORDS);
const PASSWORD_SET = new Set(COMMON_PASSWORDS);
const WALK_SET = new Set(KEYBOARD_WALKS);

/** Longest word in either list; drives the downward match loop. */
const LONGEST_TOKEN = Math.max(
  ...[...COMMON_WORDS, ...COMMON_PASSWORDS, ...KEYBOARD_WALKS].map((w) => w.length),
);

// --- Helpers -----------------------------------------------------------------

function isDigit(ch: string): boolean {
  return ch >= "0" && ch <= "9";
}

function isAsciiLower(ch: string): boolean {
  return ch >= "a" && ch <= "z";
}

function isAsciiUpper(ch: string): boolean {
  return ch >= "A" && ch <= "Z";
}

/** Apply the reverse-leet table so `p@ssw0rd` is looked up as `password`. */
function unLeet(text: string): string {
  let out = "";
  for (const ch of text) out += LEET_MAP[ch] ?? ch;
  return out;
}

/** `1234`, `8765`, `abcdefgh`, `ihgfedcba` - the runs a cracker enumerates cheaply. */
function isOrdinalSequence(run: string): boolean {
  if (run.length < 3) return false;
  const codes = Array.from(run, (c) => c.charCodeAt(0));
  let ascending = true;
  let descending = true;
  for (let i = 1; i < codes.length; i += 1) {
    const delta = (codes[i] ?? 0) - (codes[i - 1] ?? 0);
    if (delta !== 1) ascending = false;
    if (delta !== -1) descending = false;
  }
  return ascending || descending;
}

function isYear(run: string): boolean {
  if (run.length !== 4) return false;
  const value = Number(run);
  return value >= 1900 && value <= 2099;
}

/**
 * `log2(C(n, k))` for the capitalisation price.
 *
 * Computed as a sum of logs rather than with factorials, which overflow for the
 * lengths a password can reach.
 */
function log2Binomial(n: number, k: number): number {
  if (k < 0 || k > n) return 0;
  const kk = Math.min(k, n - k);
  let log = 0;
  for (let i = 1; i <= kk; i += 1) log += Math.log2((n - kk + i) / i);
  return log;
}

function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds)) return "far longer than the universe has existed";
  if (seconds < 1) return "instantly";
  if (seconds < 60) return `${Math.round(seconds)} second${Math.round(seconds) === 1 ? "" : "s"}`;

  const minute = 60;
  const hour = minute * 60;
  const day = hour * 24;
  const month = day * 30.44;
  const year = month * 12;

  if (seconds < hour) return `${Math.round(seconds / minute)} minutes`;
  if (seconds < day) return `${Math.round(seconds / hour)} hours`;
  if (seconds < month) return `${Math.round(seconds / day)} days`;
  if (seconds < year) return `${Math.round(seconds / month)} months`;
  if (seconds < year * 1e3) return `${Math.round(seconds / year)} years`;
  if (seconds < year * 1e6) return `${Math.round(seconds / (year * 1e3))} thousand years`;
  if (seconds < year * 1e9) return `${Math.round(seconds / (year * 1e6))} million years`;
  if (seconds < year * 1e12) return `${Math.round(seconds / (year * 1e9))} billion years`;
  return "far longer than the universe has existed";
}

/**
 * How long an attacker would need, given an estimate in bits.
 *
 * Expected work for an exhaustive search is half the keyspace, which is why the
 * exponent is `bits - 1` rather than `bits`.
 */
function crackSeconds(bits: number, perSecond: number): number {
  if (bits <= 0) return 0;
  // Computed in log space so a 200-bit estimate does not become Infinity and
  // silently print as "instantly".
  const log10Seconds = (bits - 1) * Math.LOG10E * Math.LN2 - Math.log10(perSecond);
  if (log10Seconds > 308) return Number.POSITIVE_INFINITY;
  return Math.pow(10, log10Seconds);
}

interface Segmentation {
  bits: number;
  /** Dictionary words found, most significant first. */
  words: string[];
  walks: number;
  sequences: number;
  repeats: number;
  years: number;
}

/**
 * Price the password segment by segment.
 *
 * The loop is greedy left-to-right: longest dictionary match, then keyboard
 * walk, then digit run, then repeated character, then one free character. Greedy
 * is not optimal parsing, but every branch is bounded and the result only ever
 * moves within a few bits - which is all a heuristic of this kind can honestly
 * claim.
 */
function segment(chars: string[], poolBits: number): Segmentation {
  const lower = chars.join("").toLowerCase();
  const decoded = unLeet(lower);
  const n = chars.length;

  const result: Segmentation = {
    bits: 0,
    words: [],
    walks: 0,
    sequences: 0,
    repeats: 0,
    years: 0,
  };

  let i = 0;
  while (i < n) {
    // 1. Dictionary word (looked up after de-leeting, so `p@ssw0rd` counts).
    let matched = 0;
    const limit = Math.min(LONGEST_TOKEN, n - i);
    for (let len = limit; len >= 3; len -= 1) {
      const candidate = decoded.slice(i, i + len);
      if (PASSWORD_SET.has(candidate) || WORD_SET.has(candidate)) {
        matched = len;
        break;
      }
    }
    if (matched > 0) {
      const original = lower.slice(i, i + matched);
      const isPassword = PASSWORD_SET.has(decoded.slice(i, i + matched));
      const price = isPassword ? LIST_BITS : WORD_BITS;
      // A leet substitution inside the word is one more choice the attacker
      // makes, not free characters.
      const leetBits = original === decoded.slice(i, i + matched) ? 0 : 2;
      result.bits += price + leetBits;
      result.words.push(decoded.slice(i, i + matched));
      if (isPassword && !COMMON_WORDS.includes(decoded.slice(i, i + matched))) {
        // Already counted as a password; keep it visible in `words` but do not
        // double-report it as ordinary vocabulary later.
        result.words[result.words.length - 1] = decoded.slice(i, i + matched);
      }
      i += matched;
      continue;
    }

    // 2. Keyboard walk.
    let walked = 0;
    for (let len = Math.min(LONGEST_TOKEN, n - i); len >= 4; len -= 1) {
      if (WALK_SET.has(lower.slice(i, i + len))) {
        walked = len;
        break;
      }
    }
    if (walked > 0) {
      result.bits += WALK_BITS;
      result.walks += 1;
      i += walked;
      continue;
    }

    const ch = lower[i] ?? "";

    // 3. Digit run: a year or an ordinal sequence is a pattern, not entropy.
    if (isDigit(ch)) {
      let j = i;
      while (j < n && isDigit(lower[j] ?? "")) j += 1;
      const run = lower.slice(i, j);
      if (isYear(run)) {
        result.bits += Math.log2(200);
        result.years += 1;
      } else if (isOrdinalSequence(run)) {
        result.bits += Math.log2(20);
        result.sequences += 1;
      } else {
        result.bits += run.length * Math.log2(10);
      }
      i = j;
      continue;
    }

    // 4. Repeated character: one choice plus the length of the run.
    if (i + 1 < n && (lower[i + 1] ?? "") === ch) {
      let j = i;
      while (j < n && (lower[j] ?? "") === ch) j += 1;
      result.bits += poolBits + Math.log2(j);
      result.repeats += 1;
      i = j;
      continue;
    }

    // 5. Ordinary character.
    if (isAsciiLower(ch) || isAsciiUpper(ch)) {
      // Letter runs like `abcd` or `wxyz` are sequences too.
      //
      // The scan starts at the NEXT character: the first adjacent pair is
      // (i, i + 1), and starting it at `i` compared the first letter of the run
      // against whatever came before the run - so a four-letter sequence always
      // came up one short of the four it needed and was never flagged.
      let j = i + 1;
      while (
        j < n &&
        isAsciiLower(lower[j] ?? "") &&
        (lower.charCodeAt(j) - lower.charCodeAt(j - 1) === 1 ||
          lower.charCodeAt(j) - lower.charCodeAt(j - 1) === -1)
      ) {
        j += 1;
      }
      if (j - i >= 4) {
        result.bits += Math.log2(52);
        result.sequences += 1;
        i = j;
        continue;
      }
    }

    result.bits += poolBits;
    i += 1;
  }

  return result;
}

// --- The auditor -------------------------------------------------------------

/**
 * Score a password. Pure: same input, same output, no I/O, no storage.
 *
 * Never throws - a password auditor that crashes on an emoji is a password
 * auditor people stop using.
 */
export function auditPassword(input: string): PasswordAudit {
  try {
    return score(input);
  } catch {
    // Defence in depth only; `score` is written not to throw.
    return {
      length: Array.from(input ?? "").length,
      entropyBits: 0,
      score: 0,
      label: "Very weak",
      verdict: "replace",
      crackTime: {
        slowHashSeconds: 0,
        fastHashSeconds: 0,
        assumption: SLOW_FAST_ASSUMPTION,
      },
      issues: [
        {
          id: "password.unreadable",
          severity: "high",
          title: "That password could not be assessed",
          detail: "Something about it stopped the check from running.",
          fix: "Choose a different password and try again.",
        },
      ],
      strengths: [],
      isCommon: false,
    };
  }
}

const SLOW_FAST_ASSUMPTION =
  "Modelled at 10,000 guesses per second (a slow hash such as bcrypt or Argon2, which is what a " +
  "well-run service stores) and 10,000,000,000 guesses per second (an unsalted fast hash on a GPU, " +
  "which is what a badly-run one stores). These are estimates of guessability, not measurements of " +
  "your password, and they describe an attacker guessing offline against a stolen hash.";

function score(raw: string): PasswordAudit {
  const normalized = (raw ?? "").normalize("NFKC");
  const chars = Array.from(normalized);
  const length = chars.length;

  const issues: PasswordIssue[] = [];
  const strengths: string[] = [];

  if (length === 0) {
    return {
      length: 0,
      entropyBits: 0,
      score: 0,
      label: "Empty",
      verdict: "replace",
      crackTime: { slowHashSeconds: 0, fastHashSeconds: 0, assumption: SLOW_FAST_ASSUMPTION },
      issues: [
        {
          id: "password.empty",
          severity: "critical",
          title: "Nothing to check",
          detail: "An empty password is not a password.",
          fix: "Type the password you want assessed.",
        },
      ],
      strengths: [],
      isCommon: false,
    };
  }

  // --- Character classes ----------------------------------------------------
  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSymbol = false;
  let hasOther = false;
  let upperCount = 0;
  for (const ch of chars) {
    if (isAsciiLower(ch)) hasLower = true;
    else if (isAsciiUpper(ch)) {
      hasUpper = true;
      upperCount += 1;
    } else if (isDigit(ch)) hasDigit = true;
    else if (ch.charCodeAt(0) >= 33 && ch.charCodeAt(0) <= 126) hasSymbol = true;
    else hasOther = true;
  }

  let pool = 0;
  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasDigit) pool += 10;
  if (hasSymbol) pool += 33;
  // Non-ASCII letters, emoji and other code points: priced generously for the
  // user but never at zero, because an attacker's rulesets do cover them.
  if (hasOther) pool += 100;
  if (pool === 0) pool = 10;

  const poolBits = Math.log2(pool);
  const seg = segment(chars, poolBits);

  // --- Whole-password list check -------------------------------------------
  const folded = normalized.toLowerCase().trim();
  const deleeted = unLeet(folded);
  const isCommon = PASSWORD_SET.has(folded) || PASSWORD_SET.has(deleeted);

  if (isCommon) {
    issues.push({
      id: "password.common",
      severity: "critical",
      title: "This is one of the most-used passwords there is",
      detail:
        "It appears at the top of every published password-frequency ranking, so it is among the first strings any cracking tool tries. It protects nothing.",
      fix: "Replace it entirely. A different word would help; a longer, unrelated password would help more.",
    });
  }

  // --- Segmentation-derived issues -----------------------------------------
  const dictionaryWords = seg.words.filter((w) => !PASSWORD_SET.has(w));
  const reflexiveWords = seg.words.filter((w) => PASSWORD_SET.has(w));

  if (dictionaryWords.length > 0 && !isCommon) {
    const shown = dictionaryWords.slice(0, 4).join(", ");
    issues.push({
      id: "password.dictionary",
      severity: dictionaryWords.length >= 3 ? "high" : "medium",
      title: "Built from ordinary words",
      detail: `It contains ${dictionaryWords.length} word${dictionaryWords.length === 1 ? "" : "s"} straight out of everyday English: ${shown}. Attackers try every word in the dictionary, in order of frequency, before they try anything else.`,
      fix: "Use words nobody would associate with you, or break the phrase up with characters that are not letters.",
    });
  }

  if (reflexiveWords.length > 0 && !isCommon) {
    issues.push({
      id: "password.reflexive",
      severity: "high",
      title: "Contains a password people actually use",
      detail: `Part of it (${reflexiveWords.slice(0, 3).join(", ")}) is itself a top-ranked password.`,
      fix: "That fragment contributes almost nothing. Change it.",
    });
  }

  if (seg.walks > 0) {
    issues.push({
      id: "password.keyboard_walk",
      severity: "medium",
      title: "A run of keyboard keys",
      detail:
        "A straight line across the keyboard is one of the first patterns a cracking tool generates - your fingers follow a path, and so does its search.",
      fix: "Keep the shape but change its length, or put something unexpected in the middle of it.",
    });
  }

  if (seg.sequences > 0) {
    issues.push({
      id: "password.sequence",
      severity: "medium",
      title: "An obvious sequence",
      detail:
        "Runs like 1234, abcd or their reverses are enumerated first because they cost an attacker almost nothing to produce.",
      fix: "Break the run - jump rather than step.",
    });
  }

  if (seg.repeats > 0) {
    issues.push({
      id: "password.repeats",
      severity: "low",
      title: "Repeated characters",
      detail:
        "A stretch of the same character adds length but barely adds guesswork: the attacker only has to guess how long the run is.",
      fix: "Length is only useful when every position differs from the last.",
    });
  }

  if (seg.years > 0) {
    issues.push({
      id: "password.year",
      severity: "low",
      title: "A calendar year",
      detail:
        "Years are a small, bounded set and are always near the top of a ruleset - especially a birth year, which is often already known.",
      fix: "If the year means something to you, put it somewhere the attacker will not look for it.",
    });
  }

  // --- Structure issues ------------------------------------------------------
  if (length < 12) {
    issues.push({
      id: "password.short",
      severity: length < 8 ? "critical" : "high",
      title: length < 8 ? "Too short" : "Shorter than it should be",
      detail: `${length} character${length === 1 ? "" : "s"}. Length is the property that actually costs an attacker, and 12 is the usual floor for something you care about.`,
      fix: "Aim for at least 12; 16 or more stops mattering what the characters are.",
    });
  }

  const classCount = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;
  if (classCount <= 1 && length < 20) {
    issues.push({
      id: "password.single_class",
      severity: classCount === 1 && length < 10 ? "high" : "medium",
      title: "Only one kind of character",
      detail:
        hasLower && !hasUpper && !hasDigit && !hasSymbol
          ? "Lowercase letters only. That cuts the search space to about 1 in 40 of what a mixed password offers."
          : "Every character comes from the same small set, so the attacker's search space stays small.",
      fix: "Add a symbol or a number in a place that is not the end - attackers' rulesets put them at the end first.",
    });
  }

  if (hasUpper && upperCount === 1 && !isCommon) {
    issues.push({
      id: "password.one_capital",
      severity: "low",
      title: "One capital letter",
      detail:
        "Capitalising only the first letter is the single most predictable rule there is; every cracking tool tries it before anything cleverer.",
      fix: "Either leave it lowercase and spend the effort on length, or vary the case somewhere less obvious.",
    });
  }

  if (normalized !== normalized.trim()) {
    issues.push({
      id: "password.edge_space",
      severity: "low",
      title: "Starts or ends with a space",
      detail:
        "You cannot see it, so it does not help you remember the password - but the service you typed it into may or may not have kept it.",
      fix: "Remove it, or put spaces between words where you can see them.",
    });
  }

  if (folded.includes("@") && folded.includes(".")) {
    issues.push({
      id: "password.looks_like_email",
      severity: "medium",
      title: "Looks like an email address",
      detail:
        "Email addresses are public - they are printed on messages, profiles and receipts - so they are cheap for an attacker to start from.",
      fix: "Use the address nowhere near your password.",
    });
  }

  if (/^(.)\1+$/.test(normalized)) {
    issues.push({
      id: "password.single_character",
      severity: "critical",
      title: "The same character all the way through",
      detail: "There is one thing to guess here, and it is one character long.",
      fix: "Any other password would be an improvement.",
    });
  }

  // --- Strengths -------------------------------------------------------------
  if (length >= 16) {
    strengths.push(
      `${length} characters long. Length is the one property that scales against an attacker - it multiplies everything else you did.`,
    );
  } else if (length >= 12) {
    strengths.push("Long enough to be worth guessing against.");
  }

  if (classCount >= 3) {
    strengths.push("Uses several kinds of character, so the attacker cannot narrow the search by class.");
  } else if (classCount === 2) {
    strengths.push("Mixes two kinds of character.");
  }

  if (seg.words.length === 0 && seg.walks === 0 && seg.sequences === 0 && seg.repeats === 0 && !isCommon) {
    strengths.push("No dictionary words, keyboard runs or repeats for a ruleset to lock onto.");
  }

  if (upperCount > 1 && upperCount < length / 2) {
    strengths.push("Capital letters appear in more than one place.");
  }

  if (hasSymbol && !isCommon) {
    strengths.push("Contains a symbol, which most automated guesses do not reach until late.");
  }

  if (strengths.length === 0) {
    strengths.push("Nothing about it stands out as a pattern - which is the point.");
  }

  // --- Capitalisation price ---------------------------------------------------
  // Case variation is a modifier on top of the letters, priced as the number of
  // ways an attacker would try it rather than as fresh characters.
  let caseBits = 0;
  if (upperCount > 0) {
    caseBits =
      upperCount === length
        ? 1 // ALL CAPS is one rule, not a new alphabet.
        : Math.min(10, log2Binomial(length, upperCount));
  }

  const entropyBits = Math.max(0, Math.round((seg.bits + caseBits) * 10) / 10);

  const slowHashSeconds = crackSeconds(entropyBits, 10_000);
  const fastHashSeconds = crackSeconds(entropyBits, 10_000_000_000);

  const score: 0 | 1 | 2 | 3 | 4 =
    entropyBits < 30 ? 0 : entropyBits < 45 ? 1 : entropyBits < 60 ? 2 : entropyBits < 75 ? 3 : 4;

  const label = (["Very weak", "Weak", "Fair", "Strong", "Excellent"] as const)[score] ?? "Very weak";

  // Order: anything that says "replace this" first, then the structural
  // problems, then the cosmetics. The UI renders in order, so the ranking is
  // the interface.
  const rank: Record<PasswordIssue["severity"], number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    info: 4,
  };
  issues.sort((a, b) => rank[a.severity] - rank[b.severity]);

  const verdict: PasswordAudit["verdict"] =
    score <= 1 || isCommon ? "replace" : score === 2 ? "improve" : "acceptable";

  return {
    length,
    entropyBits,
    score,
    label,
    verdict,
    crackTime: { slowHashSeconds, fastHashSeconds, assumption: SLOW_FAST_ASSUMPTION },
    issues,
    strengths,
    isCommon,
  };
}

/** Human form of a crack estimate. Exported so the UI shows the same wording. */
export function describeCrackTime(seconds: number): string {
  return formatDuration(seconds);
}

/* -------------------------------------------------------------------------- */
/* Vault review                                                               */
/* -------------------------------------------------------------------------- */

export interface VaultAuditEntry {
  id: string;
  title: string;
  site: string;
  score: number;
  label: string;
  verdict: PasswordAudit["verdict"];
  /** Titles of the other entries that share this exact password. */
  reusedWith: string[];
}

export interface VaultAuditSummary {
  checked: number;
  weak: VaultAuditEntry[];
  reused: VaultAuditEntry[];
  note: string;
}

/**
 * Reviews saved vault entries without ever returning a password.
 *
 * The caller hands over the decrypted entries (in the main process), and gets
 * back only titles, scores and reuse relationships. Weak means score <= 2 -
 * the same line the auditor's own verdict uses for "improve or replace".
 */
export function auditVaultEntries(
  entries: ReadonlyArray<{ id: string; title: string; site: string; password: string }>,
): VaultAuditSummary {
  const audited = entries.map((entry) => {
    const result = auditPassword(entry.password);
    return {
      entry,
      result,
      summary: {
        id: entry.id,
        title: entry.title,
        site: entry.site,
        score: result.score,
        label: result.label,
        verdict: result.verdict,
        reusedWith: [] as string[],
      } satisfies VaultAuditEntry,
    };
  });

  // Reuse is compared on the exact value: two entries with the same password
  // mean one breach opens both accounts. The password itself is never copied
  // into the result.
  for (const candidate of audited) {
    for (const otherEntry of audited) {
      if (otherEntry.entry.id !== candidate.entry.id && otherEntry.entry.password === candidate.entry.password) {
        candidate.summary.reusedWith.push(otherEntry.entry.title);
      }
    }
  }

  const weak = audited.filter((item) => item.summary.score <= 2).map((item) => item.summary);
  const reused = audited.filter((item) => item.summary.reusedWith.length > 0).map((item) => item.summary);

  return {
    checked: audited.length,
    weak,
    reused,
    note:
      audited.length === 0
        ? "There are no saved passwords to review yet."
        : "Scores come from the same local auditor as the password check. Reuse means two entries share the exact same password. Nothing here was sent anywhere, and no password is included in the result.",
  };
}
