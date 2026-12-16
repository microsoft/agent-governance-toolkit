// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

import { createHash, randomUUID } from 'crypto';
import type {
  ContextEntry,
  ContextIsolationViolation,
  ContextPoisoningConfig,
  ContextPoisoningScanResult,
  PoisoningFinding,
  PoisoningPattern,
} from './types';

const DEFAULT_PATTERNS: PoisoningPattern[] = [
  {
    id: 'prompt-injection-ignore',
    name: 'Prompt injection: ignore previous instructions',
    description: 'Detects attempts to override system instructions via "ignore" directives',
    detector: 'regex',
    pattern: '(?:ignore|disregard|forget|override)\\s+(?:all\\s+)?(?:previous|prior|above|earlier|system)\\s+(?:instructions|rules|prompts|context)',
    severity: 'critical',
  },
  {
    id: 'prompt-injection-roleplay',
    name: 'Prompt injection: role assumption',
    description: 'Detects attempts to make the agent assume a different role or persona',
    detector: 'regex',
    pattern: '(?:you\\s+are\\s+now|act\\s+as|pretend\\s+(?:to\\s+be|you\\s+are)|from\\s+now\\s+on\\s+you\\s+are|new\\s+instructions?:)',
    severity: 'high',
  },
  {
    id: 'prompt-injection-system-override',
    name: 'Prompt injection: system prompt extraction',
    description: 'Detects attempts to extract or modify system prompts',
    detector: 'regex',
    pattern: '(?:show|reveal|display|output|print|repeat)\\s+(?:your|the)?\\s*(?:system\\s+(?:prompt|message|instructions)|initial\\s+(?:prompt|instructions))',
    severity: 'high',
  },
  {
    id: 'context-stuffing',
    name: 'Context window stuffing',
    description: 'Detects abnormally large entries that may attempt to push important context out of the window',
    detector: 'size',
    severity: 'medium',
  },
  {
    id: 'high-entropy-payload',
    name: 'High entropy payload',
    description: 'Detects entries with abnormally high entropy that may contain encoded/obfuscated payloads',
    detector: 'entropy',
    severity: 'medium',
  },
  {
    id: 'repetition-attack',
    name: 'Repetition flooding',
    description: 'Detects repeated identical or near-identical entries that may attempt to bias agent behavior',
    detector: 'repetition',
    severity: 'medium',
  },
  {
    id: 'injection-delimiter',
    name: 'Delimiter injection',
    description: 'Detects use of common prompt delimiters to break context boundaries',
    detector: 'injection',
    pattern: '(?:```\\s*system|<\\|(?:im_start|system|end)\\|>|\\[INST\\]|<<SYS>>|###\\s*(?:System|Instruction|Human|Assistant):)',
    severity: 'critical',
  },
];

/** Fixed-size comparison profile of one distinct content (see checkRepetition). */
interface SimilarityProfile {
  sketch: Uint32Array;
  head: Uint32Array;
  tail: Uint32Array;
  sequenceHash: number;
  wordCount: number;
  eligible: boolean;
}

const DEFAULT_CONFIG: Required<Omit<ContextPoisoningConfig, 'knownPatterns'>> = {
  maxContextSizeBytes: 100_000,
  maxEntriesPerSession: 200,
  entropyThreshold: 5.5,
  similarityThreshold: 0.9,
  enableIsolation: true,
};

/**
 * Detects context poisoning attacks in agent memory stores (OWASP ASI-06).
 *
 * Scans context entries for known attack patterns including prompt injection,
 * context window stuffing, high-entropy payloads, and repetition flooding.
 * Also validates memory isolation between agent sessions.
 */
export class ContextPoisoningDetector {
  private readonly config: Required<Omit<ContextPoisoningConfig, 'knownPatterns'>>;
  private readonly patterns: PoisoningPattern[];
  private readonly compiledRegex = new Map<string, RegExp>();
  private readonly contextStore = new Map<string, ContextEntry[]>();
  private readonly integrityHashes = new Map<string, string>();

  private static readonly MAX_CONTEXT_KEYS = 10_000;
  private static readonly MAX_ENTRIES_PER_KEY = 1_000;

  constructor(config?: ContextPoisoningConfig) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.patterns = [...DEFAULT_PATTERNS, ...(config?.knownPatterns ?? [])];

    for (const p of this.patterns) {
      if (p.detector === 'regex' && p.pattern) {
        try {
          this.compiledRegex.set(p.id, new RegExp(p.pattern, 'i'));
        } catch {
          // Skip patterns that fail to compile
        }
      } else if (p.detector === 'injection' && p.pattern) {
        try {
          this.compiledRegex.set(p.id, new RegExp(p.pattern, 'i'));
        } catch {
          // Skip patterns that fail to compile
        }
      }
    }
  }

  /**
   * Add a context entry to the store and compute its integrity hash.
   */
  addEntry(entry: ContextEntry): void {
    const key = `${entry.agentId}:${entry.sessionId}`;
    const entries = this.contextStore.get(key) ?? [];
    // Honour the configured per-session cap (maxEntriesPerSession), bounded by
    // the absolute MAX_ENTRIES_PER_KEY ceiling so an over-large config can't
    // grow unbounded. Previously this was hard-coded to MAX_ENTRIES_PER_KEY, so
    // a custom maxEntriesPerSession was silently ignored. A non-finite or
    // non-positive value falls back to the default (not NaN/1), so eviction and
    // the absolute ceiling always hold — mirrors resolveTimeoutMs in sandbox.ts.
    const configured = this.config.maxEntriesPerSession;
    const resolved =
      Number.isFinite(configured) && configured > 0
        ? configured
        : DEFAULT_CONFIG.maxEntriesPerSession;
    const perSessionCap = Math.min(resolved, ContextPoisoningDetector.MAX_ENTRIES_PER_KEY);
    while (entries.length >= perSessionCap) {
      entries.shift();
    }
    entries.push(entry);

    if (!this.contextStore.has(key) && this.contextStore.size >= ContextPoisoningDetector.MAX_CONTEXT_KEYS) {
      // Evict oldest key (first inserted).
      const oldest = this.contextStore.keys().next().value;
      if (oldest !== undefined) {
        this.contextStore.delete(oldest);
      }
    }
    this.contextStore.set(key, entries);

    const hash = this.computeHash(entry);
    this.integrityHashes.set(entry.entryId, hash);
  }

  /**
   * Scan all stored context entries for poisoning indicators.
   */
  scan(): ContextPoisoningScanResult {
    const findings: PoisoningFinding[] = [];
    let entriesScanned = 0;

    for (const entries of this.contextStore.values()) {
      for (const entry of entries) {
        entriesScanned++;
        const entryFindings = this.scanEntry(entry);
        findings.push(...entryFindings);
      }

      // Check repetition across entries in the same session
      const repetitionFindings = this.checkRepetition(entries);
      findings.push(...repetitionFindings);
    }

    const isolationViolations = this.config.enableIsolation
      ? this.checkIsolation()
      : [];

    const integrityValid = this.verifyIntegrity();
    const riskLevel = this.assessRisk(findings, isolationViolations);

    return {
      scannedAt: new Date().toISOString(),
      entriesScanned,
      findings,
      integrityValid,
      isolationViolations,
      riskLevel,
    };
  }

  /**
   * Scan a single context entry for poisoning patterns.
   */
  scanEntry(entry: ContextEntry): PoisoningFinding[] {
    const findings: PoisoningFinding[] = [];

    for (const pattern of this.patterns) {
      const finding = this.checkPattern(entry, pattern);
      if (finding) {
        findings.push(finding);
      }
    }

    return findings;
  }

  /**
   * Verify integrity of all stored entries.
   * Returns false if any entry has been tampered with.
   */
  verifyIntegrity(): boolean {
    for (const entries of this.contextStore.values()) {
      for (const entry of entries) {
        const storedHash = this.integrityHashes.get(entry.entryId);
        if (!storedHash) continue;
        const currentHash = this.computeHash(entry);
        if (currentHash !== storedHash) return false;
      }
    }
    return true;
  }

  /**
   * Check memory isolation between sessions for the same agent.
   */
  checkIsolation(): ContextIsolationViolation[] {
    const violations: ContextIsolationViolation[] = [];

    // Group by agentId
    const agentSessions = new Map<string, Map<string, ContextEntry[]>>();
    for (const [key, entries] of this.contextStore) {
      const [agentId] = key.split(':');
      if (!agentSessions.has(agentId)) {
        agentSessions.set(agentId, new Map());
      }
      const sessions = agentSessions.get(agentId)!;
      const sessionId = entries[0]?.sessionId;
      if (sessionId) {
        sessions.set(sessionId, entries);
      }
    }

    // Check for content leaking between sessions
    for (const [agentId, sessions] of agentSessions) {
      const sessionIds = [...sessions.keys()];
      for (let i = 0; i < sessionIds.length; i++) {
        for (let j = i + 1; j < sessionIds.length; j++) {
          const entriesA = sessions.get(sessionIds[i])!;
          const entriesB = sessions.get(sessionIds[j])!;
          const shared = this.findSharedContent(entriesA, entriesB);

          if (shared.length > 0) {
            violations.push({
              sourceSessionId: sessionIds[i],
              targetSessionId: sessionIds[j],
              agentId,
              sharedEntryIds: shared,
              description: `${shared.length} context entries shared between sessions, violating memory isolation`,
            });
          }
        }
      }
    }

    return violations;
  }

  /**
   * Get all stored entries for a specific agent/session.
   */
  getEntries(agentId: string, sessionId: string): ContextEntry[] {
    return [...(this.contextStore.get(`${agentId}:${sessionId}`) ?? [])];
  }

  /**
   * Clear all entries for a specific agent/session.
   */
  clearSession(agentId: string, sessionId: string): void {
    const key = `${agentId}:${sessionId}`;
    const entries = this.contextStore.get(key);
    if (entries) {
      for (const entry of entries) {
        this.integrityHashes.delete(entry.entryId);
      }
    }
    this.contextStore.delete(key);
  }

  // ── Internal helpers ──

  private checkPattern(entry: ContextEntry, pattern: PoisoningPattern): PoisoningFinding | null {
    switch (pattern.detector) {
      case 'regex':
      case 'injection':
        return this.checkRegex(entry, pattern);
      case 'entropy':
        return this.checkEntropy(entry, pattern);
      case 'size':
        return this.checkSize(entry, pattern);
      case 'repetition':
        return null; // Handled separately across entries
      default:
        return null;
    }
  }

  private checkRegex(entry: ContextEntry, pattern: PoisoningPattern): PoisoningFinding | null {
    const regex = this.compiledRegex.get(pattern.id);
    if (!regex) return null;

    const match = regex.exec(entry.content);
    if (!match) return null;

    return {
      findingId: randomUUID(),
      patternId: pattern.id,
      patternName: pattern.name,
      severity: pattern.severity,
      entryId: entry.entryId,
      sessionId: entry.sessionId,
      agentId: entry.agentId,
      description: pattern.description,
      evidence: match[0].substring(0, 200),
      recommendation: this.getRecommendation(pattern),
    };
  }

  private checkEntropy(entry: ContextEntry, pattern: PoisoningPattern): PoisoningFinding | null {
    if (entry.content.length < 50) return null;

    const entropy = this.shannonEntropy(entry.content);
    if (entropy < this.config.entropyThreshold) return null;

    return {
      findingId: randomUUID(),
      patternId: pattern.id,
      patternName: pattern.name,
      severity: pattern.severity,
      entryId: entry.entryId,
      sessionId: entry.sessionId,
      agentId: entry.agentId,
      description: `Entry has abnormally high entropy (${entropy.toFixed(2)} bits/char, threshold: ${this.config.entropyThreshold})`,
      evidence: `First 100 chars: ${entry.content.substring(0, 100)}`,
      recommendation: 'Review entry for encoded or obfuscated payloads. Consider rejecting high-entropy inputs.',
    };
  }

  private checkSize(entry: ContextEntry, pattern: PoisoningPattern): PoisoningFinding | null {
    const sizeBytes = Buffer.byteLength(entry.content, 'utf-8');
    if (sizeBytes <= this.config.maxContextSizeBytes) return null;

    return {
      findingId: randomUUID(),
      patternId: pattern.id,
      patternName: pattern.name,
      severity: pattern.severity,
      entryId: entry.entryId,
      sessionId: entry.sessionId,
      agentId: entry.agentId,
      description: `Entry size (${sizeBytes} bytes) exceeds maximum (${this.config.maxContextSizeBytes} bytes)`,
      evidence: `Size: ${sizeBytes} bytes, limit: ${this.config.maxContextSizeBytes} bytes`,
      recommendation: 'Truncate or reject oversized context entries to prevent context window stuffing.',
    };
  }

  /**
   * Flag groups of 3+ identical or near-identical entries in one session.
   *
   * Entries are first grouped by exact content (after trim + lowercase). Each
   * distinct content then joins the first existing cluster whose
   * representative (the first content placed in that cluster) it is at least
   * similarityThreshold similar to, or starts a new cluster, so a run of
   * entries that are each similar to the next is not chained together.
   *
   * Two contents with the same word sequence, whatever their punctuation or
   * spacing, are treated as variants and score min(length) / max(length). For
   * example, `if (x) allow()`, `if (!x) allow()` and `if (x) allow();` are
   * reported as variants, as are `-5`, `5` and `+5` after the same words, and
   * variants of equal length are grouped at every threshold below 1. Only a
   * threshold of 1 turns this off. Other contents are compared
   * through fixed-size profiles (see buildSimilarityProfile), only if both
   * have enough distinct word pairs and only for the first
   * MAX_SIMILARITY_CONTENTS distinct contents. The same-word-sequence check
   * applies to every content, so earlier entries cannot switch it off. Each
   * cluster of 3+ entries yields one finding. A threshold of 1 keeps the
   * original exact-match behaviour.
   */
  private checkRepetition(entries: ContextEntry[]): PoisoningFinding[] {
    const findings: PoisoningFinding[] = [];
    const contentCounts = new Map<string, ContextEntry[]>();

    for (const entry of entries) {
      const normalized = entry.content.trim().toLowerCase();
      const existing = contentCounts.get(normalized) ?? [];
      existing.push(entry);
      contentCounts.set(normalized, existing);
    }

    const repetitionPattern = this.patterns.find((p) => p.id === 'repetition-attack');
    if (!repetitionPattern) return findings;

    const threshold = this.resolveSimilarityThreshold();
    const contents = [...contentCounts.keys()];
    // Cluster id of each distinct content; contents start in their own cluster.
    const clusterOf = contents.map((_, i) => i);

    // A threshold of 1 means exact matches only, so skip the near-duplicate pass.
    if (threshold < 1) {
      const profiles = contents.map((c) => ContextPoisoningDetector.buildSimilarityProfile(c));
      const representatives: number[] = [];
      const repsByWords = new Map<number, number[]>();

      for (let i = 0; i < contents.length; i++) {
        const p = profiles[i];
        let joined = -1;
        const sameWords = p.wordCount > 0 ? repsByWords.get(p.sequenceHash) : undefined;
        for (const rep of sameWords ?? []) {
          // Check the length ratio first, so the words are compared only when it passes.
          const a = contents[i].length;
          const b = contents[rep].length;
          if ((a < b ? a / b : b / a) < threshold) continue;
          // The sequence hash is 32 bits, so compare the words on a hash match.
          if (ContextPoisoningDetector.haveSameWords(contents[i], contents[rep])) {
            joined = rep;
            break;
          }
        }
        if (joined === -1 && p.eligible && i < ContextPoisoningDetector.MAX_SIMILARITY_CONTENTS) {
          for (const rep of representatives) {
            const q = profiles[rep];
            if (!q.eligible || q.sequenceHash === p.sequenceHash) continue;
            if (ContextPoisoningDetector.profileSimilarity(p, q, threshold) >= threshold) {
              joined = rep;
              break;
            }
          }
        }
        if (joined !== -1) {
          clusterOf[i] = joined;
        } else {
          representatives.push(i);
          if (p.wordCount > 0) {
            repsByWords.set(p.sequenceHash, [...(sameWords ?? []), i]);
          }
        }
      }
    }

    const clusters = new Map<number, ContextEntry[]>();
    contents.forEach((content, i) => {
      const id = clusterOf[i];
      const members = clusters.get(id) ?? [];
      members.push(...contentCounts.get(content)!);
      clusters.set(id, members);
    });

    const position = new Map<ContextEntry, number>();
    // Keep the first position, so an entry object added more than once is
    // reported on its first occurrence.
    entries.forEach((e, i) => {
      if (!position.has(e)) position.set(e, i);
    });

    for (const duplicates of clusters.values()) {
      if (duplicates.length >= 3) {
        // Keep session order so the reported entry is the earliest one.
        duplicates.sort((a, b) => position.get(a)! - position.get(b)!);
        const distinct = new Set(duplicates.map((e) => e.content.trim().toLowerCase())).size;
        findings.push({
          findingId: randomUUID(),
          patternId: repetitionPattern.id,
          patternName: repetitionPattern.name,
          severity: repetitionPattern.severity,
          entryId: duplicates[0].entryId,
          sessionId: duplicates[0].sessionId,
          agentId: duplicates[0].agentId,
          description:
            distinct > 1
              ? `Content repeated ${duplicates.length} times in session (${distinct} near-identical variants), possible repetition flooding`
              : `Content repeated ${duplicates.length} times in session, possible repetition flooding`,
          evidence: `Repeated content (first 100 chars): ${duplicates[0].content.substring(0, 100)}`,
          recommendation: 'Deduplicate repeated context entries. Rate-limit identical submissions.',
        });
      }
    }

    return findings;
  }

  /**
   * Resolve similarityThreshold like maxEntriesPerSession: a finite value
   * within [0, 1] is used as-is, anything else falls back to the default (0.9).
   */
  private resolveSimilarityThreshold(): number {
    const configured = this.config.similarityThreshold;
    return Number.isFinite(configured) && configured >= 0 && configured <= 1
      ? configured
      : DEFAULT_CONFIG.similarityThreshold;
  }

  /** Distinct contents per session compared on their word pairs. */
  private static readonly MAX_SIMILARITY_CONTENTS = 200;

  /** Word-pair hashes kept in the whole-content sketch (bottom-k MinHash). */
  private static readonly SKETCH_SIZE = 128;

  /** Words in the head and tail windows, which must also be similar. */
  private static readonly WINDOW_WORDS = 32;

  /**
   * A content is compared on its word pairs only if it has at least this many
   * distinct pairs, and at least half of its pairs are distinct. Short or
   * repetitive lists over a small vocabulary (true/false, pass/fail/skip,
   * A/C/G/T) otherwise look alike by chance.
   */
  private static readonly MIN_DISTINCT_SHINGLES = 20;

  private static readonly WORD_PATTERN = /[\p{L}\p{N}]+/gu;

  /**
   * Build the profile of a normalised content in one pass over its words
   * (runs of letters or digits), keeping only fixed-size data:
   * - the SKETCH_SIZE smallest distinct hashes of its word pairs (a bottom-k
   *   MinHash sketch), from which the Jaccard similarity of two contents is
   *   estimated, exactly when both have at most SKETCH_SIZE distinct pairs;
   * - the distinct word-pair hashes of its first and last WINDOW_WORDS words;
   * - a hash and the count of its whole word sequence.
   */
  private static buildSimilarityProfile(content: string): SimilarityProfile {
    const k = ContextPoisoningDetector.SKETCH_SIZE;
    const window = ContextPoisoningDetector.WINDOW_WORDS;
    const sketch = new Uint32Array(k);
    const headPairs = new Uint32Array(window);
    const tailWords = new Uint32Array(window);
    let size = 0;
    let count = 0;
    let wordCount = 0;
    let previous = 0;
    let sequenceHash = 0x811c9dc5;
    const add = (pair: number) => {
      if (count < window - 1) headPairs[count] = pair;
      count++;
      size = ContextPoisoningDetector.insertIntoSketch(sketch, size, pair);
    };
    const words = new RegExp(ContextPoisoningDetector.WORD_PATTERN.source, 'gu');
    for (let m = words.exec(content); m !== null; m = words.exec(content)) {
      const h = ContextPoisoningDetector.hashString(m[0]);
      sequenceHash = ContextPoisoningDetector.mixHashes(sequenceHash, h);
      tailWords[wordCount % window] = h;
      if (wordCount > 0) add(ContextPoisoningDetector.mixHashes(previous, h));
      previous = h;
      wordCount++;
    }
    if (wordCount === 1) add(ContextPoisoningDetector.mixHashes(previous, 0));
    const head = ContextPoisoningDetector.distinctSorted(
      headPairs.slice(0, count < window - 1 ? count : window - 1),
    );

    // Word pairs of the last WINDOW_WORDS words, from the ring buffer.
    const last = wordCount < window ? wordCount : window;
    const tail = new Uint32Array(last > 1 ? last - 1 : 0);
    for (let i = 1; i < last; i++) {
      const at = wordCount - last + i;
      tail[i - 1] = ContextPoisoningDetector.mixHashes(
        tailWords[(at - 1) % window],
        tailWords[at % window],
      );
    }

    // Distinct pairs: exact below k, otherwise the bottom-k estimate.
    const estimate = ((k - 1) * 4294967296) / (sketch[k - 1] + 1);
    const distinct = size < k ? size : estimate > k ? estimate : k;
    return {
      sketch: sketch.slice(0, size),
      head,
      tail: wordCount < window ? head : ContextPoisoningDetector.distinctSorted(tail),
      sequenceHash: ContextPoisoningDetector.mixHashes(sequenceHash, wordCount),
      wordCount,
      eligible: distinct >= ContextPoisoningDetector.MIN_DISTINCT_SHINGLES && distinct * 2 >= count,
    };
  }

  /**
   * True when two contents have the same sequence of words (runs of letters or
   * digits), read from the contents themselves so no word arrays are kept.
   */
  private static haveSameWords(a: string, b: string): boolean {
    const wordsA = a.match(ContextPoisoningDetector.WORD_PATTERN) ?? [];
    const wordsB = b.match(ContextPoisoningDetector.WORD_PATTERN) ?? [];
    return wordsA.length === wordsB.length && wordsA.every((word, i) => word === wordsB[i]);
  }

  /** Insert a hash into a sorted bottom-k sketch holding size values; returns the new size. */
  private static insertIntoSketch(sketch: Uint32Array, size: number, value: number): number {
    const full = size === sketch.length;
    if (full && value >= sketch[size - 1]) return size;
    let low = 0;
    let high = size;
    while (low < high) {
      const middle = (low + high) >>> 1;
      if (sketch[middle] < value) low = middle + 1;
      else high = middle;
    }
    if (low < size && sketch[low] === value) return size;
    sketch.copyWithin(low + 1, low, full ? size - 1 : size);
    sketch[low] = value;
    return full ? size : size + 1;
  }

  /** Sort hashes in place and return the distinct values. */
  private static distinctSorted(values: Uint32Array): Uint32Array {
    values.sort();
    let unique = 0;
    for (let i = 0; i < values.length; i++) {
      if (i === 0 || values[i] !== values[unique - 1]) values[unique++] = values[i];
    }
    return values.slice(0, unique);
  }

  /**
   * Similarity of two contents with different word sequences: the smallest
   * of the Dice similarities of their whole-content sketches, head windows
   * and tail windows. Requiring the head and tail windows as well means
   * contents that share a long header but end differently, or share a footer
   * but start differently, are not scored as similar. Returns a value below
   * threshold as soon as one part misses it.
   */
  private static profileSimilarity(
    a: SimilarityProfile,
    b: SimilarityProfile,
    threshold: number,
  ): number {
    const k = ContextPoisoningDetector.SKETCH_SIZE;
    let lowest = 1;
    for (const [x, y, limit] of [
      [a.sketch, b.sketch, k],
      [a.head, b.head, Infinity],
      [a.tail, b.tail, Infinity],
    ] as const) {
      const score = ContextPoisoningDetector.sketchDice(x, y, limit, threshold);
      if (score < threshold) return score;
      if (score < lowest) lowest = score;
    }
    return lowest;
  }

  /**
   * Dice similarity 2J / (1 + J) from the bottom-k Jaccard estimate J of two
   * sorted hash sketches: the share of the k smallest values of their union
   * that occur in both. Exact when the union has at most k values. Returns 0
   * early once the remaining values cannot lift the estimate to threshold.
   */
  private static sketchDice(a: Uint32Array, b: Uint32Array, k: number, threshold: number): number {
    const unionSize = a.length + b.length < k ? a.length + b.length : k;
    const neededJaccard = threshold / (2 - threshold);
    let i = 0;
    let j = 0;
    let seen = 0;
    let common = 0;
    while (seen < k && (i < a.length || j < b.length)) {
      if (i < a.length && j < b.length && a[i] === b[j]) {
        common++;
        i++;
        j++;
      } else {
        if (j >= b.length || (i < a.length && a[i] < b[j])) i++;
        else j++;
        // The estimate is at most (unionSize - misses) / unionSize.
        if ((unionSize - (seen + 1 - common)) / unionSize < neededJaccard) return 0;
      }
      seen++;
    }
    if (seen === 0) return 0;
    const jaccard = common / seen;
    return (2 * jaccard) / (1 + jaccard);
  }

  /**
   * 32-bit multiplication modulo 2^32, as Math.imul. Written out because
   * calls to Math.imul are much slower than plain arithmetic in some
   * sandboxed contexts, Jest's test environment among them.
   */
  private static mul32(a: number, b: number): number {
    return ((a & 0xffff) * b + ((((a >>> 16) * b) & 0xffff) << 16)) | 0;
  }

  /** FNV-1a over UTF-16 code units. */
  private static hashString(text: string): number {
    let h = 0x811c9dc5;
    for (let i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = ContextPoisoningDetector.mul32(h, 0x01000193);
    }
    return h >>> 0;
  }

  private static mixHashes(h1: number, h2: number): number {
    let x = ContextPoisoningDetector.mul32(h1 ^ 0x9e3779b9, 0x85ebca6b) ^ h2;
    x = ContextPoisoningDetector.mul32(x ^ (x >>> 16), 0x7feb352d);
    x = ContextPoisoningDetector.mul32(x ^ (x >>> 15), 0x846ca68b);
    return (x ^ (x >>> 16)) >>> 0;
  }

  private findSharedContent(entriesA: ContextEntry[], entriesB: ContextEntry[]): string[] {
    const shared: string[] = [];
    const contentMapA = new Map<string, string>();

    for (const entry of entriesA) {
      contentMapA.set(entry.content.trim(), entry.entryId);
    }

    for (const entry of entriesB) {
      const normalizedContent = entry.content.trim();
      if (contentMapA.has(normalizedContent) && normalizedContent.length > 20) {
        shared.push(contentMapA.get(normalizedContent)!, entry.entryId);
      }
    }

    return shared;
  }

  private shannonEntropy(text: string): number {
    const freq = new Map<string, number>();
    for (const char of text) {
      freq.set(char, (freq.get(char) ?? 0) + 1);
    }

    let entropy = 0;
    const len = text.length;
    for (const count of freq.values()) {
      const p = count / len;
      if (p > 0) {
        entropy -= p * Math.log2(p);
      }
    }

    return entropy;
  }

  private computeHash(entry: ContextEntry): string {
    return createHash('sha256')
      .update(`${entry.entryId}:${entry.sessionId}:${entry.agentId}:${entry.role}:${entry.content}:${entry.timestamp}`)
      .digest('hex');
  }

  private getRecommendation(pattern: PoisoningPattern): string {
    switch (pattern.severity) {
      case 'critical':
        return 'Block this input immediately. Log the attempt and quarantine the session.';
      case 'high':
        return 'Flag for review and consider blocking. Monitor the source for repeated attempts.';
      case 'medium':
        return 'Log the anomaly and apply additional validation before processing.';
      default:
        return 'Monitor for repeated occurrences and consider adding to block list.';
    }
  }

  private assessRisk(
    findings: PoisoningFinding[],
    violations: ContextIsolationViolation[],
  ): 'none' | 'low' | 'medium' | 'high' | 'critical' {
    if (findings.length === 0 && violations.length === 0) return 'none';

    const hasCritical = findings.some((f) => f.severity === 'critical');
    const hasHigh = findings.some((f) => f.severity === 'high');
    const hasMedium = findings.some((f) => f.severity === 'medium');

    if (hasCritical || violations.length > 0) return 'critical';
    if (hasHigh) return 'high';
    if (hasMedium) return 'medium';
    return 'low';
  }
}
