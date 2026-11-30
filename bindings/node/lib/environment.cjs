'use strict';

const native = require('./native.cjs');
/** @type {import('./client-native.cjs').NativeEnvironment} */
module.exports = new native.NativeEnvironment();
