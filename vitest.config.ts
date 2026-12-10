import { defineConfig } from 'vitest/config';

process.loadEnvFile();

export default defineConfig({ test: { include: ['tests/**/*.test.ts'] } });
