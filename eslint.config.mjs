import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  // Vendored chatcn.dev hooks (installed via the shadcn CLI) read refs during
  // render on purpose. These React Compiler rules only matter with the compiler
  // on, which this app does not use; keep upstream code as-is so updates apply
  // cleanly.
  {
    files: ["src/@hooks/**"],
    rules: {
      "react-hooks/refs": "off",
      "react-hooks/immutability": "off",
    },
  },
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // OpenGrep rule fixtures are deliberately vulnerable sample code.
    "rules/**",
    // IDE packages: their own dependencies and build output.
    "ide/**/node_modules/**",
    "ide/**/dist/**",
    // Eval fixtures are deliberately vulnerable sample code.
    "eval/fixtures/**",
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
  ]),
]);

export default eslintConfig;
