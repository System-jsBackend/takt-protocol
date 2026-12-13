import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import solc from "solc";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const contractsDir = path.resolve(__dirname, "../../../contracts");
const distDir = path.resolve(__dirname, "../dist");

export interface CompiledContractArtifact {
  contractName: string;
  abi: readonly unknown[];
  bytecode: `0x${string}`;
}

export function compileContracts(): Record<string, CompiledContractArtifact> {
  const files = ["WrappedTakt.sol", "TaktHashchainChannel.sol", "MockERC20.sol"];
  const sources: Record<string, { content: string }> = {};
  for (const f of files) {
    sources[f] = {
      content: fs.readFileSync(path.join(contractsDir, f), "utf8"),
    };
  }

  const input = {
    language: "Solidity",
    sources,
    settings: {
      evmVersion: "paris",
      optimizer: { enabled: true, runs: 200 },
      outputSelection: {
        "*": {
          "*": ["abi", "evm.bytecode.object"],
        },
      },
    },
  };

  const rawOut = JSON.parse(solc.compile(JSON.stringify(input))) as {
    errors?: Array<{ severity: string; formattedMessage: string }>;
    contracts?: Record<string, Record<string, { abi: unknown[]; evm: { bytecode: { object: string } } }>>;
  };

  const fatal = (rawOut.errors ?? []).filter((e) => e.severity === "error");
  if (fatal.length > 0) {
    throw new Error("Solidity compilation failed:\n" + fatal.map((e) => e.formattedMessage).join("\n"));
  }

  const result: Record<string, CompiledContractArtifact> = {};
  for (const file of files) {
    const fileContracts = rawOut.contracts?.[file] ?? {};
    for (const [name, artifact] of Object.entries(fileContracts)) {
      result[name] = {
        contractName: name,
        abi: artifact.abi,
        bytecode: `0x${artifact.evm.bytecode.object}`,
      };
    }
  }
  return result;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const compiled = compileContracts();
  fs.mkdirSync(distDir, { recursive: true });
  fs.writeFileSync(path.join(distDir, "compiled.json"), JSON.stringify(compiled, null, 2), "utf8");
  console.log("Compiled contracts:", Object.keys(compiled).join(", "));
}
