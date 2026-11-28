# Roadmap

Ideas for the scanner, in the order they are likely to be worked on. They are not release
commitments; the [changelog](CHANGELOG.md) lists what has shipped. Open an issue to argue
for a different order.

## Next

- **Wider embedded schema packs.** Today each provider pack describes about 40 resource
  types. Adding the most-used types raises how many resources get the unknown-argument and
  ForceNew checks without a license key. A scan already names the types it could not check.
- **Promote experimental rules.** The Google Cloud rules report without blocking until
  their findings have been reviewed on real repositories. False-positive reports are what
  moves a rule from `experimental` to `validated`.
- **Terraform JSON syntax.** `.tf.json` files are reported as not analysed. Parsing them
  would remove that gap.

## Later

- Removal of the Go-style single-dash options, announced in the changelog first.
- More providers with embedded packs.

## Not planned

- Running Terraform or reading cloud state by default. The default scan stays offline and
  credential-free; cloud read access remains opt-in.
