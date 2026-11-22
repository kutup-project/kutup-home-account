// Prints the licence texts of the web UI's production dependencies (including the bundled
// fonts). Input: the JSON of `pnpm licenses list --prod --json` on stdin.
// Run through scripts/third-party-licenses.sh.
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'

const LICENCE_FILE = /^(licen[cs]e|copying|notice|ofl)([.-].*)?$/i
const RULE = '-'.repeat(80)

const MIT = `MIT License

Copyright (c) <holder>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.`

const byLicence = JSON.parse(readFileSync(0, 'utf8'))
const packages = Object.values(byLicence)
  .flat()
  .flatMap((p) => p.versions.map((version, i) => ({ ...p, version, path: p.paths[i] ?? p.paths[0] })))
  .sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version))

// identical texts are printed once, under all the packages that carry them
const groups = new Map()
const missing = []
for (const p of packages) {
  const files = readdirSync(p.path).filter((f) => LICENCE_FILE.test(f)).sort()
  let text
  if (files.length > 0) {
    text = files.map((f) => readFileSync(join(p.path, f), 'utf8').replace(/\r\n/g, '\n').trim()).join('\n\n')
  } else if (p.license === 'MIT' && p.author) {
    // published without its licence file: the standard text with the author the package names
    text = MIT.replace('<holder>', p.author)
  } else {
    missing.push(`${p.name} ${p.version} (${p.license})`)
    continue
  }
  const key = `${p.license}\n${text}`
  if (!groups.has(key)) groups.set(key, { license: p.license, text, users: [] })
  groups.get(key).users.push(`  ${p.name} ${p.version}${p.homepage ? `  ${p.homepage}` : ''}`)
}
if (missing.length > 0) {
  // a notice file must not quietly leave a package out
  console.error(`no licence file found in:\n  ${missing.join('\n  ')}`)
  process.exit(1)
}
for (const g of groups.values()) {
  console.log(`${RULE}\n${g.license}\nUsed by:\n${g.users.join('\n')}\n${RULE}\n\n${g.text}\n\n`)
}
