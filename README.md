# OpenMLS Browser Encryption

Bro mai apna messaging web mai encryption feature la rha hu lekin ye wala work nhi ho pa rha usko tu krde

Follow the attached implementation_plan (3).md exactly — specifically the "Copy-Paste Prompt" block: build ONLY `crypto-wasm/` (OpenMLS 0.10.0 Rust crate, native + wasm_bindgen browser tests, README) and `.github/workflows/build-crypto-wasm.yml`. No React UI, server, database or Supabase code. No fake encryption, mocks or stubs, and do not fabricate Cargo.lock, checksums or test output.

This project was built with [Lovable](https://lovable.dev).

## Build with Lovable

Continue developing this project in the [Lovable editor](https://lovable.dev/projects/1b0a5748-b333-45bf-8f72-919ded88149c).

- **Ship faster**: describe what you want to build and Lovable handles the code.
- **Stay in sync**: every change made in Lovable is committed straight to this repository.
- **Full ownership**: this code is yours. Push to `main` on GitHub and your changes sync back into Lovable, ready for your next prompt.

## Development

Prefer working locally? You need Node.js and npm — [install with nvm](https://github.com/nvm-sh/nvm#installing-and-updating).

```sh
git clone <this-repository-url>
cd <repository-name>
npm i
npm run dev
```
