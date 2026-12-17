import esbuild from 'esbuild';
import fs from 'node:fs/promises';

await fs.mkdir('dist/assets', { recursive: true });
await fs.copyFile('index.html', 'dist/index.html');
const options = {
  entryPoints: ['src/App.jsx'], bundle: true, minify: true,
  sourcemap: false, target: ['es2020'], outfile: 'dist/assets/app.js',
  define: { 'process.env.NODE_ENV': '"production"' },
  legalComments: 'linked',
};
if (process.argv.includes('--watch')) {
  const context = await esbuild.context(options);
  await context.watch();
  console.log('Watching src/. Start the backend and refresh your browser to see changes.');
} else {
  await esbuild.build(options);
  console.log('Built offline-ready frontend in frontend/dist/.');
}
