import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const sourceRoot = resolve(process.cwd(), 'src');
const stylesheet = readFileSync(join(sourceRoot, 'styles.css'), 'utf8');

function collectTsxFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((entry) => {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) {
      return collectTsxFiles(path);
    }
    return path.endsWith('.tsx') ? [path] : [];
  });
}

describe('utility styles', () => {
  it('defines every layout and gap utility used by components', () => {
    const defined = new Set(
      [...stylesheet.matchAll(/\.(stack|row|hstack|gap-\d+)\b/g)].map(
        (match) => match[1],
      ),
    );
    const used = new Set<string>();
    for (const file of collectTsxFiles(sourceRoot)) {
      const text = readFileSync(file, 'utf8');
      for (const match of text.matchAll(/className="([^"]*)"/g)) {
        for (const token of match[1].split(/\s+/)) {
          if (/^(stack|row|hstack|gap-\d+)$/.test(token)) {
            used.add(token);
          }
        }
      }
    }

    const missing = [...used].filter((token) => !defined.has(token)).sort();
    expect(missing).toEqual([]);
  });
});
