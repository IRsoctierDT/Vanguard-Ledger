import { defineConfig } from 'vitest/config';

// Unit tests run in Node against pure logic modules; no browser or dev server needed.
export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
  },
});
