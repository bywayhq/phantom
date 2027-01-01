'use strict';

const { PhantomError } = require('./errors.cjs');

function loadNative() {
  const failure = (code, message, cause) => {
    const error = new PhantomError(code, message);
    if (cause !== undefined) Object.defineProperty(error, 'cause', {value: cause});
    return error;
  };
  const load = (name) => {
    try { return require(name); }
    catch (cause) { throw failure('NativeLoad', 'Phantom native library could not be loaded', cause); }
  };
  if (require('node:fs').existsSync(require('node:path').join(__dirname, '..', 'phantom.node'))) {
    return load('../phantom.node');
  }
  let packageName;
  const known = process.arch === 'x64' || process.arch === 'arm64';
  if (process.platform === 'win32' && process.arch === 'x64') packageName = '@byway/phantom-win32-x64-msvc';
  else if (process.platform === 'darwin' && known) packageName = `@byway/phantom-darwin-${process.arch}`;
  else if (process.platform === 'linux' && known) {
    let glibc;
    try { glibc = process.report.getReport().header.glibcVersionRuntime; }
    catch (cause) { throw failure('NativePlatformUnsupported', 'Phantom requires a supported native host', cause); }
    // A Linux Node.js that reports no glibc runtime is a musl build.
    const libc = typeof glibc === 'string' && glibc.length > 0 ? 'gnu' : 'musl';
    packageName = `@byway/phantom-linux-${process.arch}-${libc}`;
  }
  if (packageName === undefined) {
    throw failure('NativePlatformUnsupported', 'Phantom has no native package for this host');
  }
  let metadataPath;
  try { metadataPath = require.resolve(`${packageName}/package.json`); }
  catch (cause) {
    throw failure(cause?.code === 'MODULE_NOT_FOUND' ? 'NativePackageMissing' : 'NativeLoad',
      'Phantom requires its matching optional native package; install with optional dependencies enabled', cause);
  }
  const metadata = load(metadataPath);
  if (metadata.name !== packageName || metadata.version !== require('../package.json').version) {
    throw failure('NativePackageVersion', 'Phantom facade and native package versions must match exactly');
  }
  return load(packageName);
}

module.exports = loadNative();
