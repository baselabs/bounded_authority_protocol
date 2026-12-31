import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { build } from "esbuild";

const root = import.meta.dirname;
const outfile = "dist/bap-browser-profiles.mjs";
const outputPath = resolve(root, outfile);
const noticesFile = "dist/bap-browser-profiles.LICENSES.txt";
const { metafile, outputFiles } = await build({
  absWorkingDir: root,
  entryPoints: ["src/index.ts"],
  outfile,
  bundle: true,
  format: "esm",
  platform: "browser",
  target: "es2022",
  // esbuild activates browser for this platform; the verifier also exposes bap-portable.
  conditions: ["bap-portable", "browser"],
  minify: true,
  legalComments: "external",
  metafile: true,
  write: false,
});

const { imports, inputs } = metafile.outputs[outfile];
const contributors = Object.keys(inputs).filter((path) => inputs[path].bytesInOutput > 0);
const bundle = outputFiles.find(({ path }) => path === outputPath);
const legalComments = outputFiles.find(({ path }) => path === outputPath + ".LEGAL.txt");
if (imports.length !== 0 || !bundle || outputFiles.length !== (legalComments ? 2 : 1)) {
  throw new Error("Expected one self-contained ESM bundle");
}
if (!contributors.includes("node_modules/@bounded-authority-protocol/verifier/dist/src/crypto/portable.js")) {
  throw new Error("Expected the verifier's portable crypto backend");
}

// A package can contribute many modules. Resolve the innermost installed package for each one.
const packagePaths = new Set();
for (const path of contributors) {
  const parts = path.split("/");
  const index = parts.lastIndexOf("node_modules") + 1;
  if (index > 0) {
    packagePaths.add(parts.slice(0, index + (parts[index].startsWith("@") ? 2 : 1)).join("/"));
  }
}

async function packageNotices(path) {
  const dir = resolve(root, path);
  const { name, version, license } = JSON.parse(await readFile(resolve(dir, "package.json"), "utf8"));
  const files = (await readdir(dir)).filter((file) => /^(licen[cs]e|notice|copying)(\.[\w-]+)?$/i.test(file)).sort();
  if (files.length === 0) throw new Error(`Missing license or notice text for ${name}@${version}`);
  const texts = await Promise.all(files.map(async (file) => {
    const text = await readFile(resolve(dir, file), "utf8");
    return `${file}\n${text.replaceAll("\r\n", "\n").trimEnd()}`;
  }));
  return [`${name}@${version} (${license})`, ...texts].join("\n\n");
}

const notices = [
  "@baselabs/bap-browser-profiles\nCopyright 2026 BaseLabs Holdings LLC\n\n" +
    (await readFile(resolve(root, "LICENSE"), "utf8")).replaceAll("\r\n", "\n").trimEnd(),
  ...await Promise.all([...packagePaths].sort().map(packageNotices)),
];
if (legalComments) notices.push(`Source notices\n\n${legalComments.text.trimEnd()}`);

await mkdir(resolve(root, "dist"), { recursive: true });
await writeFile(resolve(root, noticesFile), notices.join("\n\n---\n\n") + "\n");
await writeFile(outputPath, bundle.contents);
