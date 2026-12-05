const [, , mode, ...args] = process.argv;

if (mode === 'argv') {
  const expected = ['--config', 'C:\\Users\\JVPAN\\OneDrive\\Documents\\PAL config with spaces.json',
    'node --test --test-reporter=tap "two exact tests.mjs"'];
  if (JSON.stringify(args) !== JSON.stringify(expected)) process.exit(31);
  process.stdout.write('MAIN_ARGV_FIXTURE_PASS\n');
} else if (mode === 'exit23') {
  process.exit(23);
} else if (mode === 'timeout') {
  setTimeout(() => process.exit(0), 5000);
} else {
  process.exit(32);
}
