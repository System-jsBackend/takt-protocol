import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { compileContracts, type CompiledContractArtifact } from "./compile.js";

export type { CompiledContractArtifact };
export { compileContracts };

let cached: Record<string, CompiledContractArtifact> | null = null;

export function getCompiledContracts(): Record<string, CompiledContractArtifact> {
  if (cached) return cached;
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const jsonPath = path.resolve(__dirname, "./compiled.json");
  if (fs.existsSync(jsonPath)) {
    cached = JSON.parse(fs.readFileSync(jsonPath, "utf8")) as Record<string, CompiledContractArtifact>;
    return cached;
  }
  cached = compileContracts();
  return cached;
}

export const WRAPPED_TAKT_ARTIFACT = () => getCompiledContracts().WrappedTakt;
export const HASHCHAIN_CHANNEL_ARTIFACT = () => getCompiledContracts().TaktHashchainChannel;
export const MOCK_ERC20_ARTIFACT = () => getCompiledContracts().MockERC20;
