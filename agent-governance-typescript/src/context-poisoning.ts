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

/** Per-scan cache of interned separators for the punctuation tie-break. */
interface SeparatorCache {
  ids: Map<string, number>;
  texts: string[];
  gaps: Map<number, Int32Array>;
  histograms: Map<number, { ids: Int32Array; counts: Int32Array }>;
  budget: number;
}

/** Fixed-size comparison profile of one distinct content (see checkRepetition). */
interface SimilarityProfile {
  sketch: Uint32Array;
  distinct: number;
  head: Uint32Array;
  tail: Uint32Array;
  sequenceHash: number;
  eligible: boolean;
  words: string[];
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
   * Entries are first grouped by exact content (after trim + lowercase), then
   * those groups are merged into clusters when their contents are at least
   * similarityThreshold similar. Each distinct content joins the first
   * existing cluster whose representative (the first content placed in that
   * cluster) it is similar to, or starts a new cluster, so a run of entries
   * that are each similar to the next is not chained into one cluster.
   *
   * Similarity is computed from a fixed-size profile per distinct content (see
   * buildSimilarityProfile and profileSimilarity), so one comparison costs the
   * same whatever the content length, and at most MAX_SIMILARITY_CONTENTS
   * distinct contents take part in the near-duplicate pass. Contents beyond
   * that cap, and contents whose words repeat too much for a word-pair
   * comparison to mean anything, are still grouped by exact content. Each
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
      const limit = Math.min(contents.length, ContextPoisoningDetector.MAX_SIMILARITY_CONTENTS);
      const profiles = contents
        .slice(0, limit)
        .map((c) => ContextPoisoningDetector.buildSimilarityProfile(c));
      const separators: SeparatorCache = {
        ids: new Map<string, number>(),
        texts: [],
        gaps: new Map<number, Int32Array>(),
        histograms: new Map<number, { ids: Int32Array; counts: Int32Array }>(),
        budget: ContextPoisoningDetector.MAX_SEPARATOR_STEPS_PER_SCAN,
      };
      const representatives: number[] = [];

      for (let i = 0; i < limit; i++) {
        if (!profiles[i].eligible) continue;
        let joined = -1;
        for (const rep of representatives) {
          const similarity = ContextPoisoningDetector.profileSimilarity(
            contents,
            profiles,
            i,
            rep,
            threshold,
            separators,
          );
          if (similarity >= threshold) {
            joined = rep;
            break;
          }
        }
        if (joined === -1) {
          representatives.push(i);
        } else {
          clusterOf[i] = joined;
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
    entries.forEach((e, i) => position.set(e, i));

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

  /** Distinct contents per session that take part in near-duplicate comparison. */
  private static readonly MAX_SIMILARITY_CONTENTS = 200;

  /** Shingle hashes kept in the whole-content sketch (bottom-k MinHash). */
  private static readonly SKETCH_SIZE = 128;

  /** Words in the head and tail windows compared on their own. */
  private static readonly WINDOW_WORDS = 32;

  /**
   * A content takes part in the near-duplicate pass only if at least this
   * fraction of its word pairs are distinct. Below it the vocabulary is too
   * small for word pairs to tell unrelated contents apart (random true/false,
   * 0/1 or A/C/G/T sequences).
   */
  private static readonly MIN_DISTINCT_SHINGLE_RATIO = 0.5;

  /** Separator comparison steps, in total, that the punctuation tie-break may take per scan. */
  private static readonly MAX_SEPARATOR_STEPS_PER_SCAN = 250_000;

  private static readonly WORD_PATTERN = /[\p{L}\p{N}]+/gu;

  /**
   * Build the comparison profile of a normalised content. Words are runs of
   * letters or digits, and shingles are pairs of consecutive words, hashed to
   * 32 bits. The profile holds:
   * - the SKETCH_SIZE smallest distinct shingle hashes of the whole content,
   *   from which the Jaccard similarity of two contents' shingle sets is
   *   estimated (exactly when both have at most SKETCH_SIZE shingles);
   * - the distinct shingle hashes of the first and of the last WINDOW_WORDS
   *   words, compared on their own so that contents sharing a long header but
   *   ending differently (or sharing a footer but starting differently) are
   *   not scored as similar;
   * - a hash of the full word sequence, used to detect contents that differ
   *   only in punctuation and spacing.
   * Building it is linear in the content length.
   */
  private static buildSimilarityProfile(content: string): SimilarityProfile {
    const words = content.match(ContextPoisoningDetector.WORD_PATTERN) ?? [];
    const n = words.length;
    const wordHashes = new Uint32Array(n);
    let sequenceHash = ContextPoisoningDetector.mixHashes(0x811c9dc5, n);
    for (let i = 0; i < n; i++) {
      wordHashes[i] = ContextPoisoningDetector.hashString(words[i]);
      sequenceHash = ContextPoisoningDetector.mixHashes(sequenceHash, wordHashes[i]);
    }

    // Sorted, distinct shingle hashes of words[from..to).
    const shingles = (from: number, to: number): Uint32Array => {
      const count = to - from;
      if (count <= 0) return new Uint32Array(0);
      if (count === 1) return Uint32Array.of(ContextPoisoningDetector.mixHashes(wordHashes[from], 0));
      const out = new Uint32Array(count - 1);
      for (let i = from; i + 1 < to; i++) {
        out[i - from] = ContextPoisoningDetector.mixHashes(wordHashes[i], wordHashes[i + 1]);
      }
      out.sort();
      let unique = 1;
      for (let i = 1; i < out.length; i++) {
        if (out[i] !== out[unique - 1]) out[unique++] = out[i];
      }
      return out.subarray(0, unique);
    };

    const all = shingles(0, n);
    const total = n > 1 ? n - 1 : n;
    const window = ContextPoisoningDetector.WINDOW_WORDS;
    return {
      sketch: all.slice(0, ContextPoisoningDetector.SKETCH_SIZE),
      distinct: all.length,
      head: shingles(0, Math.min(n, window)),
      tail: shingles(Math.max(0, n - window), n),
      sequenceHash,
      eligible:
        all.length > 0 && all.length >= ContextPoisoningDetector.MIN_DISTINCT_SHINGLE_RATIO * total,
      words,
    };
  }

  /**
   * Similarity of two distinct contents in [0, 1], compared with threshold.
   *
   * The score is the smallest of the Dice similarities of the whole-content
   * sketches, the head windows and the tail windows. A value returned below
   * the threshold may be any value below it: comparison stops at the first
   * part that misses. Pairs whose distinct shingle counts alone rule out the
   * threshold (a Dice score cannot exceed 2 * min(da, db) / (da + db)) are not
   * compared. Every step is bounded by SKETCH_SIZE and WINDOW_WORDS.
   *
   * When the word sequences are identical, the contents differ only in
   * punctuation and spacing, and separatorSimilarity decides.
   */
  private static profileSimilarity(
    contents: string[],
    profiles: SimilarityProfile[],
    i: number,
    j: number,
    threshold: number,
    separators: SeparatorCache,
  ): number {
    const pa = profiles[i];
    const pb = profiles[j];
    // The same word sequence gives the same shingles everywhere, so only the
    // separators can differ.
    if (pa.sequenceHash === pb.sequenceHash) {
      return ContextPoisoningDetector.separatorSimilarity(contents, profiles, i, j, threshold, separators);
    }
    const fewer = pa.distinct < pb.distinct ? pa.distinct : pb.distinct;
    if ((2 * fewer) / (pa.distinct + pb.distinct) < threshold) {
      return 0;
    }
    const k = ContextPoisoningDetector.SKETCH_SIZE;
    const whole = ContextPoisoningDetector.sketchDice(pa.sketch, pb.sketch, k, threshold);
    if (whole < threshold) return whole;
    const head = ContextPoisoningDetector.sketchDice(pa.head, pb.head, Infinity, threshold);
    if (head < threshold) return head;
    const tail = ContextPoisoningDetector.sketchDice(pa.tail, pb.tail, Infinity, threshold);
    if (tail < threshold) return tail;
    const lower = whole < head ? whole : head;
    return lower < tail ? lower : tail;
  }

  /**
   * Dice similarity 2J / (1 + J) from the bottom-k Jaccard estimate J of two
   * sorted hash sketches: the share of the k smallest values of their union
   * that occur in both. Exact when the union has at most k values. Stops
   * early, returning a value below threshold, once the remaining values
   * cannot lift the estimate to the threshold.
   */
  private static sketchDice(a: Uint32Array, b: Uint32Array, k: number, threshold: number): number {
    const unionSize = a.length + b.length < k ? a.length + b.length : k;
    // Smallest Jaccard estimate that still reaches the threshold as a Dice score.
    const neededJaccard = threshold / (2 - threshold);
    let i = 0;
    let j = 0;
    let seen = 0;
    let common = 0;
    let missed = 0;
    while (seen < k && (i < a.length || j < b.length)) {
      if (i < a.length && j < b.length && a[i] === b[j]) {
        common++;
        i++;
        j++;
      } else {
        if (j >= b.length || (i < a.length && a[i] < b[j])) {
          i++;
        } else {
          j++;
        }
        missed++;
        // The union holds at least unionSize - common values from here on,
        // so the estimate is at most (unionSize - missed) / unionSize.
        if ((unionSize - missed) / unionSize < neededJaccard) return 0;
      }
      seen++;
    }
    if (seen === 0) return 0;
    const jaccard = common / seen;
    return (2 * jaccard) / (1 + jaccard);
  }

  /**
   * Similarity of two contents with the same word sequence, which differ only
   * in the separators between words: 1 - (sum of the distances between the
   * aligned separators) / (length of the longer content). Separators are
   * interned once per content and scan, so a comparison walks two integer
   * arrays. It stops with 0 as soon as the threshold is out of reach, and
   * returns 0 once the per-scan budget of compared separators is used up, so
   * an input cannot make this path walk long contents for every pair.
   */
  private static separatorSimilarity(
    contents: string[],
    profiles: SimilarityProfile[],
    i: number,
    j: number,
    threshold: number,
    separators: SeparatorCache,
  ): number {
    const a = ContextPoisoningDetector.separatorIds(contents[i], profiles[i].words, i, separators);
    const b = ContextPoisoningDetector.separatorIds(contents[j], profiles[j].words, j, separators);
    // Same sequence hash but a different number of words: a hash collision.
    if (a.length !== b.length) return 0;
    const longer =
      contents[i].length > contents[j].length ? contents[i].length : contents[j].length;
    if (longer === 0) return 1;
    const allowed = (1 - threshold) * longer;
    // Every separator that differs costs at least 1, and at least half the
    // difference between the two separator histograms must differ. This
    // rejects most pairs without walking the separators.
    const ha = ContextPoisoningDetector.separatorHistogram(a, i, separators);
    const hb = ContextPoisoningDetector.separatorHistogram(b, j, separators);
    let x = 0;
    let y = 0;
    let unmatched = 0;
    while (x < ha.ids.length || y < hb.ids.length) {
      if (--separators.budget < 0) return 0;
      if (y >= hb.ids.length || (x < ha.ids.length && ha.ids[x] < hb.ids[y])) {
        unmatched += ha.counts[x++];
      } else if (x >= ha.ids.length || hb.ids[y] < ha.ids[x]) {
        unmatched += hb.counts[y++];
      } else {
        const difference = ha.counts[x++] - hb.counts[y++];
        unmatched += difference < 0 ? -difference : difference;
      }
      if (unmatched / 2 > allowed) return 0;
    }
    let cost = 0;
    for (let g = 0; g < a.length; g++) {
      if (--separators.budget < 0) return 0;
      if (a[g] === b[g]) continue;
      cost += ContextPoisoningDetector.gapDistance(separators.texts[a[g]], separators.texts[b[g]]);
      if (cost > allowed) return 0;
    }
    return 1 - cost / longer;
  }

  /** The separators of a content (before, between and after its words) as interned ids. */
  private static separatorIds(
    text: string,
    words: string[],
    i: number,
    separators: SeparatorCache,
  ): Int32Array {
    const cached = separators.gaps.get(i);
    if (cached) return cached;
    const ids = new Int32Array(words.length + 1);
    let end = 0;
    for (let w = 0; w < words.length; w++) {
      // Separators hold no letters or digits, so the next occurrence of the
      // word is where the word pattern matched it.
      const start = text.indexOf(words[w], end);
      ids[w] = ContextPoisoningDetector.internSeparator(text.slice(end, start), separators);
      end = start + words[w].length;
    }
    ids[words.length] = ContextPoisoningDetector.internSeparator(text.slice(end), separators);
    separators.gaps.set(i, ids);
    return ids;
  }

  /** Separator ids of contents[i] with their counts, sorted by id. */
  private static separatorHistogram(
    gaps: Int32Array,
    i: number,
    separators: SeparatorCache,
  ): { ids: Int32Array; counts: Int32Array } {
    const cached = separators.histograms.get(i);
    if (cached) return cached;
    const sorted = Int32Array.from(gaps).sort();
    const ids: number[] = [];
    const counts: number[] = [];
    for (let g = 0; g < sorted.length; g++) {
      if (g > 0 && sorted[g] === sorted[g - 1]) {
        counts[counts.length - 1]++;
      } else {
        ids.push(sorted[g]);
        counts.push(1);
      }
    }
    const histogram = { ids: Int32Array.from(ids), counts: Int32Array.from(counts) };
    separators.histograms.set(i, histogram);
    return histogram;
  }

  private static internSeparator(gap: string, separators: SeparatorCache): number {
    let id = separators.ids.get(gap);
    if (id === undefined) {
      id = separators.texts.length;
      separators.texts.push(gap);
      separators.ids.set(gap, id);
    }
    return id;
  }

  /**
   * Distance between two separators: the characters left after removing their
   * common prefix and common suffix, counted on the longer side. Exact for a
   * separator that only gained or lost characters ("!" against "!!!" is 2),
   * an upper bound on the edit distance otherwise, and constant memory.
   */
  private static gapDistance(a: string, b: string): number {
    const shorter = a.length < b.length ? a.length : b.length;
    const longer = a.length < b.length ? b.length : a.length;
    let prefix = 0;
    while (prefix < shorter && a[prefix] === b[prefix]) prefix++;
    let suffix = 0;
    while (
      suffix < shorter - prefix &&
      a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
    ) {
      suffix++;
    }
    return longer - prefix - suffix;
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
