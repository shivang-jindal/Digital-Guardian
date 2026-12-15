/**
 * Password & passphrase generator.
 *
 * Generates strong random passwords and memorable passphrases, with entropy
 * estimates computed the same way the auditor scores them - so a generated
 * password can be audited immediately for consistency.
 *
 * Dependency-free: uses Node's `crypto.randomBytes` for randomness and the
 * same word list as `shared/src/password.ts` for passphrases.
 *
 * The generated password is returned to the renderer and never stored. It is
 * held in memory only until the renderer displays it.
 */

import { randomBytes } from "node:crypto";

/** A compact word list for passphrases - common but not the top reflexive passwords. */
const PASSPHRASE_WORDS: readonly string[] = [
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
  "island", "item", "ivory", "jacket", "jungle", "junior", "karma",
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

const WORD_BITS = Math.log2(PASSPHRASE_WORDS.length); // ~9.2 bits per word

const SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?/";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const DIGITS = "0123456789";

function randomIndex(max: number): number {
  // Rejection sampling: discard values that would bias the result towards the
  // low end of the range. `max` is at most ~95 here, so the rejection rate is
  // negligible and the distribution is exactly uniform.
  if (max <= 1) return 0;
  const limit = Math.floor(0x1_0000_0000 / max) * max;
  let val: number;
  do {
    val = randomBytes(4).readUInt32BE(0) >>> 0;
  } while (val >= limit);
  return val % max;
}

function randomFrom(pool: string): string {
  return pool[randomIndex(pool.length)]!;
}

/**
 * Generate a random password from character classes.
 *
 * Entropy is computed as log2(pool_size^length) = length * log2(pool_size),
 * which overestimates slightly because we guarantee at least one character
 * from each enabled class. That is the same direction the auditor errs
 * (generous to the user), so the two stay consistent.
 */
function generateRandomPassword(opts: {
  length: number;
  includeUpper: boolean;
  includeLower: boolean;
  includeDigits: boolean;
  includeSymbols: boolean;
}): { value: string; entropyBits: number } {
  let pool = "";
  if (opts.includeUpper) pool += UPPER;
  if (opts.includeLower) pool += LOWER;
  if (opts.includeDigits) pool += DIGITS;
  if (opts.includeSymbols) pool += SYMBOLS;

  if (pool.length === 0) {
    pool = LOWER;
  }

  const poolBits = Math.log2(pool.length);
  const entropyBits = opts.length * poolBits;

  // Ensure at least one character from each enabled class.
  const guaranteed: string[] = [];
  if (opts.includeUpper) guaranteed.push(randomFrom(UPPER));
  if (opts.includeLower) guaranteed.push(randomFrom(LOWER));
  if (opts.includeDigits) guaranteed.push(randomFrom(DIGITS));
  if (opts.includeSymbols) guaranteed.push(randomFrom(SYMBOLS));

  const remaining = opts.length - guaranteed.length;
  const rest: string[] = [];
  for (let i = 0; i < remaining; i += 1) {
    rest.push(randomFrom(pool));
  }

  const all = [...guaranteed, ...rest];
  // Fisher-Yates shuffle
  for (let i = all.length - 1; i > 0; i -= 1) {
    const j = randomIndex(i + 1);
    const tmp = all[i]!;
    all[i] = all[j]!;
    all[j] = tmp;
  }

  return { value: all.join(""), entropyBits: Math.round(entropyBits * 10) / 10 };
}

/**
 * Generate a passphrase: random words joined by a separator.
 *
 * Entropy = wordCount * log2(wordListSize). This is the standard passphrase
 * model: each word is an independent choice from the list.
 */
function generatePassphrase(opts: {
  wordCount: number;
  separator: string;
}): { value: string; entropyBits: number } {
  const words: string[] = [];
  for (let i = 0; i < opts.wordCount; i += 1) {
    words.push(PASSPHRASE_WORDS[randomIndex(PASSPHRASE_WORDS.length)]!);
  }
  const value = words.join(opts.separator);
  const entropyBits = Math.round(opts.wordCount * WORD_BITS * 10) / 10;
  return { value, entropyBits };
}

const SLOW_HASH_RATE = 10_000; // bcrypt/argon2 guesses per second
const FAST_HASH_RATE = 10_000_000_000; // fast unsalted hash on GPU

function crackSeconds(bits: number, perSecond: number): number {
  if (bits <= 0) return 0;
  const log10Seconds = (bits - 1) * Math.LOG10E * Math.LN2 - Math.log10(perSecond);
  if (log10Seconds > 308) return Number.POSITIVE_INFINITY;
  return Math.pow(10, log10Seconds);
}

/**
 * Generate a password or passphrase with entropy estimates.
 */
export function generatePassword(params: {
  length?: number;
  includeUpper?: boolean;
  includeLower?: boolean;
  includeDigits?: boolean;
  includeSymbols?: boolean;
  passphrase?: boolean;
  wordCount?: number;
  separator?: string;
}): {
  value: string;
  type: "password" | "passphrase";
  entropyBits: number;
  length: number;
  crackTime: {
    slowHashSeconds: number;
    fastHashSeconds: number;
    assumption: string;
  };
  generatedAt: string;
} {
  const length = params.length ?? 20;
  const wordCount = params.wordCount ?? 4;
  const separator = params.separator ?? "-";

  let result: { value: string; entropyBits: number };
  let type: "password" | "passphrase";

  if (params.passphrase) {
    result = generatePassphrase({ wordCount, separator });
    type = "passphrase";
  } else {
    result = generateRandomPassword({
      length,
      includeUpper: params.includeUpper ?? true,
      includeLower: params.includeLower ?? true,
      includeDigits: params.includeDigits ?? true,
      includeSymbols: params.includeSymbols ?? true,
    });
    type = "password";
  }

  const slowHashSeconds = crackSeconds(result.entropyBits, SLOW_HASH_RATE);
  const fastHashSeconds = crackSeconds(result.entropyBits, FAST_HASH_RATE);

  return {
    value: result.value,
    type,
    entropyBits: result.entropyBits,
    length: type === "passphrase" ? wordCount : length,
    crackTime: {
      slowHashSeconds,
      fastHashSeconds,
      assumption:
        "Modelled at 10,000 guesses per second (a slow hash such as bcrypt or Argon2) and " +
        "10,000,000,000 guesses per second (an unsalted fast hash on a GPU). These are estimates, " +
        "not measurements of your password.",
    },
    generatedAt: new Date().toISOString(),
  };
}
