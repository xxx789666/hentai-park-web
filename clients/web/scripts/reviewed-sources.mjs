import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';

const STATES = ['pending', 'reviewed', 'blocked'];

/**
 * 解析审查表。规则与 tools/build_apple_core.py 的 review_ledger 相同，两边用 tools/review_ledger_cases.json
 * 的同一组样本测试。格式不符时直接失败，不猜测。
 */
export function parseReviewLedger(data) {
  const lines = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data).split('\n');
  if (lines.at(-1) === '') lines.pop();
  if (!lines.length) throw Error('Review ledger is empty');
  const rows = new Map();
  const spelled = new Set();
  for (const [index, raw] of lines.entries()) {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    if (index === 0) {
      if (line !== 'key,version,sha256,status,evidence') throw Error('Review ledger header mismatch');
      continue;
    }
    const fields = line.split(',');
    const [key, version, sha256, status, evidence] = fields;
    if (
      fields.length !== 5 ||
      line.includes('"') ||
      /[\u0000-\u001f\u007f-\u009f]/.test(line) ||
      !/^[A-Za-z0-9_-]{1,100}$/.test(key) ||
      key === '_app' ||
      spelled.has(key.toLowerCase()) ||
      !/^[0-9]+\.[0-9]+\.[0-9]+$/.test(version) ||
      !/^[0-9a-f]{64}$/.test(sha256) ||
      !STATES.includes(status) ||
      (status !== 'pending' && !evidence.replace(/^ +| +$/g, ''))
    ) {
      throw Error(`Review ledger line ${index + 1} is invalid`);
    }
    spelled.add(key.toLowerCase());
    rows.set(key, { version, sha256, status });
  }
  return rows;
}

/** 核对清单、每个脚本与审查表，返回通过审查的站点文件名。对不上就失败，网页版不会带入未审查的脚本。 */
export async function reviewedSourceFiles(repositoryRoot) {
  const directory = join(repositoryRoot, 'assets/sources');
  const ledger = parseReviewLedger(await readFile(join(repositoryRoot, 'docs/ios-private/sources.csv')));
  const index = JSON.parse(await readFile(join(directory, 'index.json'), 'utf8')).sources;
  const files = (await readdir(directory)).filter((name) => name.toLowerCase().endsWith('.js')).sort();
  const listed = index.map((entry) => entry.key + '.js').sort();
  const recorded = [...ledger.keys()].map((key) => key + '.js').sort();
  if (JSON.stringify(files) !== JSON.stringify(listed) || JSON.stringify(files) !== JSON.stringify(recorded)) {
    throw Error('Sources, index and review ledger list different plugins');
  }
  const reviewed = [];
  for (const entry of index) {
    const row = ledger.get(entry.key);
    const digest = createHash('sha256').update(await readFile(join(directory, entry.key + '.js'))).digest('hex');
    if (entry.version !== row.version || entry.file !== entry.key + '.js' || digest !== row.sha256) {
      throw Error(`Plugin does not match the review ledger: ${entry.key}`);
    }
    if (row.status === 'reviewed') reviewed.push(entry.file);
  }
  if (!reviewed.length) throw Error('No reviewed plugins');
  return reviewed.sort();
}
