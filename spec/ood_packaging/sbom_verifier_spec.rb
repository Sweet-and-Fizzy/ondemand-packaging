# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'
require 'json'
require 'digest'

# Drives the real consumer-side verification logic: builds a real rpm-set on disk,
# an SBOM binding each rpm's real SHA-256, and confirms the verifier fails closed --
# it checks ALL shipped rpms (subject + siblings), catches a swapped OR an unlisted
# OR a removed-then-swapped artifact, and refuses to trust the document until the
# signature verifies. Only the gpg signature check is stubbed (no keyring in the
# test env); every hash comparison and the on-disk coverage check run for real.
describe OodPackaging::SbomVerifier do
  let(:tmp) { Dir.mktmpdir }
  let(:sbom_path) { File.join(tmp, 'ondemand-4.2.1-1.el9.x86_64.cdx.json') }
  let(:verifier) { described_class.new(sbom_path: sbom_path) }

  # Two siblings plus the subject == three real artifacts to bind and check.
  let(:rpm_files) do
    {
      'ondemand'       => File.join(tmp, 'ondemand-4.2.1-1.el9.x86_64.rpm'),
      'ondemand-nginx' => File.join(tmp, 'ondemand-nginx-1.28.0-2.el9.x86_64.rpm'),
      'ondemand-ruby'  => File.join(tmp, 'ondemand-ruby-4.2.0-1.el9.x86_64.rpm')
    }
  end

  def sha(path)
    Digest::SHA256.file(path).hexdigest
  end

  def write_document(components)
    document = {
      'bomFormat'   => 'CycloneDX',
      'specVersion' => '1.6',
      'metadata'    => {
        'component' => {
          'name'   => 'ondemand',
          'hashes' => [{ 'alg' => 'SHA-256', 'content' => sha(rpm_files['ondemand']) }]
        }
      },
      'components'  => components
    }
    File.write(sbom_path, JSON.pretty_generate(document))
  end

  def sibling_component(name)
    { 'type' => 'application', 'name' => name, 'purl' => "pkg:rpm/#{name}@1.0",
      'hashes' => [{ 'alg' => 'SHA-256', 'content' => sha(rpm_files[name]) }] }
  end

  # An app dependency (gem/npm) also lives in components[] and carries a
  # SHA-256, but it is a library purl, not a shipped rpm -- the verifier must
  # NOT try to resolve it to an on-disk rpm.
  def gem_component(name, version)
    { 'type' => 'library', 'name' => name, 'purl' => "pkg:gem/#{name}@#{version}",
      'hashes' => [{ 'alg' => 'SHA-256', 'content' => 'deadbeef' }] }
  end

  before do
    rpm_files.each { |name, path| File.write(path, "real bytes for #{name}") }
    write_document([sibling_component('ondemand-nginx'), sibling_component('ondemand-ruby')])
    # No keyring in the test env: stub the signature gate to "valid, signer OK".
    allow(verifier).to receive(:signature_ok?).and_return(true)
  end

  after { FileUtils.remove_entry(tmp) }

  it 'is true when the signature is valid and every shipped rpm is covered and matches' do
    expect(verifier.verify!).to be(true)
    expect(verifier.results.map { |c| c[:name] })
      .to contain_exactly('ondemand', 'ondemand-nginx', 'ondemand-ruby')
    expect(verifier.results).to all(include(ok: true))
  end

  it 'verifies the rpm siblings and ignores app gem/npm library components ' \
     '(which carry hashes but are not shipped rpms)' do
    # This mirrors what the real generator emits: rpm siblings AND gem deps.
    write_document([sibling_component('ondemand-nginx'), sibling_component('ondemand-ruby'),
                    gem_component('rake', '13.0.6'), gem_component('json', '2.7.1')])
    expect(verifier.verify!).to be(true)
    # Only the three rpms are hash-checked; the gems are not resolved to disk.
    expect(verifier.results.map { |c| c[:name] })
      .to contain_exactly('ondemand', 'ondemand-nginx', 'ondemand-ruby')
  end

  it 'fails when a SIBLING rpm has been swapped for different bytes ' \
     '(a swap that keeps its SBOM entry)' do
    File.write(rpm_files['ondemand-ruby'], 'tampered sibling bytes')
    expect(verifier.verify!).to be(false)
    ruby_check = verifier.results.find { |c| c[:name] == 'ondemand-ruby' }
    expect(ruby_check[:ok]).to be(false)
  end

  it 'fails on the OMISSION attack: an unlisted rpm on disk that the SBOM never names ' \
     '(coverage is driven from the on-disk set, not the untrusted document)' do
    # Attacker drops an extra rpm into the dir; the signed SBOM does not list it.
    File.write(File.join(tmp, 'ondemand-evil-1.0-1.el9.x86_64.rpm'), 'malicious payload')
    expect(verifier.verify!).to be(false)
    expect(verifier.errors.join).to match(/not covered/)
  end

  it 'fails on the REMOVED-ENTRY attack: a sibling entry deleted from the SBOM while ' \
     'its (swapped) rpm still ships' do
    # Drop ondemand-ruby from the document but leave the rpm on disk (swapped).
    write_document([sibling_component('ondemand-nginx')])
    File.write(rpm_files['ondemand-ruby'], 'swapped bytes for the un-listed sibling')
    expect(verifier.verify!).to be(false)
    expect(verifier.errors.join).to match(/ondemand-ruby.*not covered|not covered.*ondemand-ruby/)
  end

  it 'fails closed when the signature does not verify, without checking hashes' do
    allow(verifier).to receive(:signature_ok?).and_return(false)
    expect(verifier.verify!).to be(false)
    expect(verifier.results).to be_empty
  end

  it 'fails closed (not crash) on a malformed SBOM document' do
    File.write(sbom_path, '{ this is not valid json')
    expect { verifier.verify! }.not_to raise_error
    expect(verifier.verify!).to be(false)
    expect(verifier.errors.join).to match(/malformed/)
  end

  it 'falls back to the ood:artifact:sha256 property for the subject when ' \
     'metadata.component has no hashes' do
    document = JSON.parse(File.read(sbom_path))
    document['metadata']['component'].delete('hashes')
    document['metadata']['properties'] =
      [{ 'name' => 'ood:artifact:sha256', 'value' => sha(rpm_files['ondemand']) }]
    File.write(sbom_path, JSON.pretty_generate(document))

    expect(verifier.verify!).to be(true)
    subject_check = verifier.results.find { |c| c[:name] == 'ondemand' }
    expect(subject_check[:ok]).to be(true)
  end

  describe 'signer identity pinning' do
    # A realistic gpg VALIDSIG line: field 1 is the SIGNING key (subkey) fpr, the
    # last field is the PRIMARY key fpr. The pin below is the primary.
    let(:primary_fpr) { 'AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555' }
    let(:subkey_fpr) { 'FFFF6666AAAA7777BBBB8888CCCC9999DDDD0000' }
    let(:verifier) do
      described_class.new(sbom_path: sbom_path, expected_fingerprint: primary_fpr)
    end

    def stub_validsig(signing_fpr, primary, exit_ok: true)
      allow(verifier).to receive(:gpg_verify_status).and_return(
        ["[GNUPG:] VALIDSIG #{signing_fpr} 2026-07-14 1760000000 0 4 0 1 8 00 #{primary}\n", exit_ok]
      )
      allow(verifier).to receive(:signature_ok?).and_call_original
      allow(File).to receive(:exist?).and_call_original
      allow(File).to receive(:exist?).with("#{sbom_path}.asc").and_return(true)
    end

    it 'accepts when the pinned fingerprint matches the PRIMARY key ' \
       '(even though a signing SUBKEY produced the signature)' do
      stub_validsig(subkey_fpr, primary_fpr)
      expect(verifier.signature_ok?).to be(true)
    end

    it 'accepts when the pinned fingerprint matches the SIGNING key field directly' do
      stub_validsig(primary_fpr, primary_fpr)
      expect(verifier.signature_ok?).to be(true)
    end

    it 'rejects when neither the signing nor the primary fingerprint matches the pin ' \
       '(any-key-in-keyring attack)' do
      stub_validsig('DEAD1111DEAD2222DEAD3333DEAD4444DEAD5555', 'BEEF1111BEEF2222BEEF3333BEEF4444BEEF5555')
      expect(verifier.signature_ok?).to be(false)
      expect(verifier.errors.join).to match(/do not match pinned/)
    end

    context 'with no pinned fingerprint' do
      # Symmetric with the producer (sbom.rb assert_signing_key!): unpinned
      # verification fails closed unless explicitly allowed, so a consumer who
      # forgets to pin does not silently accept any key in their keyring.
      let(:verifier) { described_class.new(sbom_path: sbom_path) }

      around do |example|
        original = ENV.fetch('OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT', nil)
        ENV.delete('OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT')
        example.run
      ensure
        ENV['OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT'] = original
      end

      it 'fails closed even though the signature itself is cryptographically valid' do
        stub_validsig(subkey_fpr, primary_fpr)
        expect(verifier.signature_ok?).to be(false)
        expect(verifier.errors.join).to match(/no expected GPG fingerprint pinned/)
      end

      it 'passes (with a warning) when unpinned verification is explicitly allowed' do
        unpinned = described_class.new(sbom_path: sbom_path, allow_unpinned: true)
        allow(unpinned).to receive(:gpg_verify_status).and_return(
          ["[GNUPG:] VALIDSIG #{subkey_fpr} 2026-07-14 1760000000 0 4 0 1 8 00 #{primary_fpr}\n", true]
        )
        allow(File).to receive(:exist?).and_call_original
        allow(File).to receive(:exist?).with("#{sbom_path}.asc").and_return(true)
        expect(unpinned).to receive(:warn).with(/signer identity is not checked/)
        expect(unpinned.signature_ok?).to be(true)
      end
    end

    it 'rejects when gpg exits non-zero even if a VALIDSIG line is present ' \
       '(e.g. a second, bad signature on the same file)' do
      stub_validsig(subkey_fpr, primary_fpr, exit_ok: false)
      expect(verifier.signature_ok?).to be(false)
      expect(verifier.errors.join).to match(/gpg exited non-zero/)
    end
  end
end
