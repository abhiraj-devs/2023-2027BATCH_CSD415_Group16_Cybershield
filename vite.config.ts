import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
  ],
  optimizeDeps: {
    include: [
      'lucide-react',
      'recharts',
      'hash-wasm',
      'motion',
      'firebase/app',
      'firebase/auth',
      'firebase/firestore',
    ],
  },
  server: {
    port: 3000,
    host: true,
    hmr: false,
    watch: {
      ignored: [
        '**/data/**',
        '**/dist/**',
        '**/agent/**',
        '**/docs/**',
        '**/tests/**',
        '**/server/**',
        '**/server.ts',
        '**/*.json.tmp',
      ],
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) return undefined;
          if (id.includes('/react-dom/') || id.includes('/react/') || id.includes('/scheduler/')) return 'vendor-react';
          if (id.includes('recharts') || id.includes('d3-')) return 'vendor-charts';
          if (id.includes('jspdf') || id.includes('html2canvas') || id.includes('dompurify') || id.includes('jszip')) return 'vendor-export';
          if (id.includes('firebase')) return 'vendor-firebase';
          if (id.includes('lucide-react') || id.includes('motion')) return 'vendor-ui';
          return undefined;
        },
      },
    },
  },
});
