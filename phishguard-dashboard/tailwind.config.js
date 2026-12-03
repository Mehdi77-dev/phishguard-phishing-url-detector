/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        dashboard: '#0B1120',
        panel: '#1E293B',
        accent: '#0EA5E9',
        critical: '#EF4444',
        safe: '#10B981'
      }
    },
  },
  plugins: [],
}
