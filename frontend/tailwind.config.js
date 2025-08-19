/** @type {import('tailwindcss').Config} */
module.exports = {
  // The 'content' array tells Tailwind which files to scan for class names.
  content: [
    "./src/**/*.{js,jsx,ts,tsx}", // Scan all JS/TSX files in the src directory
    "./public/index.html",
  ],
  theme: {
    // You can extend the default Tailwind theme here
    // with custom colors, fonts, spacing, etc.
    extend: {},
  },
  // You can add Tailwind plugins here
  plugins: [],
};