import { wordlist } from "@scure/bip39/wordlists/english.js";
import { getRandomBytes } from "expo-crypto";

/** Twelve words from the 2,048-word BIP-39 English list: ~132 bits of randomness. */
export const RECOVERY_WORD_COUNT = 12;

/** Accepted phrase lengths: 12 words for new vaults, plus 9 words for vaults created earlier. */
export const ACCEPTED_RECOVERY_WORD_COUNTS = [9, RECOVERY_WORD_COUNT] as const;

/** True if `count` is a supported recovery phrase length (12 words, or legacy 9 words). */
export function isValidPhraseLength(count: number) {
  return (ACCEPTED_RECOVERY_WORD_COUNTS as readonly number[]).includes(count);
}

/** Twelve different random words (a repeated word reads like a mistake when people write it down). */
export function generateRecoveryPhrase(): string[] {
  const words: string[] = [];
  while (words.length < RECOVERY_WORD_COUNT) {
    // Two random bytes → 0..65535; 65536 is a multiple of 2048, so this is unbiased.
    const [hi, lo] = getRandomBytes(2);
    const word = wordlist[((hi << 8) | lo) % wordlist.length];
    if (!words.includes(word)) words.push(word);
  }
  return words;
}

/** True if every word is on the list, to catch typos before the slow key derivation runs. */
export function isKnownWord(word: string) {
  return wordlist.includes(word.trim().toLowerCase());
}
