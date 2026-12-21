// Prints every clip the account receives and replies "got it". Run: node echo-bot.mjs "clipsync://pair?..."
import { ClipSync } from '@clipsync/sdk';
const clip = await ClipSync.pair(process.argv[2], 'Echo bot');
console.log('session (keep secret):', JSON.stringify(clip.toSession()).length, 'bytes');
clip.subscribe({
  onClip: async (c) => { if (c.content.kind === 'text') { console.log(c.content.text); await clip.sendText('got it'); } },
  onState: (s) => console.log(s),
});
