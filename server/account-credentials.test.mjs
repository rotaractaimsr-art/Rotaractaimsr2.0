import test from 'node:test';
import assert from 'node:assert/strict';
import {usernameCandidate,temporaryPassword,validReplacementPassword} from './account-credentials.mjs';
test('normalized username',()=>assert.equal(usernameCandidate('  Aravind Singh  '),'aravind.singh'));
test('fallback name',()=>assert.match(usernameCandidate('अर्जुन'),/^member\.[a-f0-9]{12}$/));
test('collision candidate',()=>assert.match(usernameCandidate('Aravind Singh',1),/^aravind\.singh\.[a-f0-9]{12}$/));
test('invalid inputs',()=>assert.throws(()=>usernameCandidate('')));
test('random temporary passwords',()=>{const items=Array.from({length:100},temporaryPassword);assert.equal(new Set(items).size,100);for(const s of items)assert.match(s,/^Aa1![A-Za-z0-9_-]{32}$/)});
test('password bounds',()=>{assert.equal(validReplacementPassword('short'),false);assert.equal(validReplacementPassword('long-enough-passphrase'),true);assert.equal(validReplacementPassword('a'.repeat(73)),false)});
