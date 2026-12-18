#!/usr/bin/env node
// Dev helper: print a fresh random 32-byte key (base64url). The Mac agent does this for real in stage 2.
import { randomBytes } from 'node:crypto';
console.log(randomBytes(32).toString('base64url'));
