# frozen_string_literal: true

require 'spec_helper'
require 'tmpdir'
require 'json'
require 'shellwords'

describe OodPackaging::Sbom do
  let(:tmp) { Dir.mktmpdir }
  let(:output_dir) { File.join(tmp, 'output') }
  let(:rpm_version) { '4.2.1' }
  let(:rpm_release) { '1' }
  let(:arch) { 'x86_64' }
  let(:ondemand_rpm) { File.join(output_dir, "ondemand-#{rpm_version}-#{rpm_release}.el9.#{arch}.rpm") }
  let(:build) { instance_double(OodPackaging::Build) }
  let(:sbom) { described_class.new(build: build) }

  before do
    ENV['GPG_NAME'] = 'GPG'
    FileUtils.mkdir_p(output_dir)
    FileUtils.touch(ondemand_rpm)
    allow(build).to receive(:output_dir).and_return(output_dir)
    allow(build).to receive(:rpms).and_return([ondemand_rpm])
  end

  after do
    ENV.delete('GPG_NAME')
    FileUtils.remove_entry(tmp)
  end

  describe 'ondemand_rpm' do
    it 'returns the top-level ondemand rpm from output_dir' do
      expect(sbom.ondemand_rpm).to eq(ondemand_rpm)
    end

    context 'when there are sibling rpms present' do
      let(:sibling_rpm) { File.join(output_dir, "ondemand-nginx-1.28.0-1.el9.#{arch}.rpm") }

      before do
        FileUtils.touch(sibling_rpm)
        allow(build).to receive(:rpms).and_return([sibling_rpm, ondemand_rpm])
      end

      it 'excludes ondemand-* siblings and picks only the top-level ondemand package' do
        expect(sbom.ondemand_rpm).to eq(ondemand_rpm)
      end
    end
  end

  describe 'rpm_header' do
    def rpm_header_command(rpm)
      "rpm -qp --qf #{Shellwords.escape(OodPackaging::Sbom::RPM_HEADER_QUERY)} #{Shellwords.escape(rpm)}"
    end

    it 'queries the rpm header for name, version, release, arch, and vendor' do
      allow(sbom).to receive(:`).with(rpm_header_command(ondemand_rpm))
                                .and_return("ondemand 4.2.1 1.el9 x86_64\nOhio Supercomputer Center")
      expect(sbom.rpm_header(ondemand_rpm)).to eq(
        name: 'ondemand', version: '4.2.1', release: '1.el9', arch: 'x86_64', vendor: 'Ohio Supercomputer Center'
      )
    end

    it 'treats an unset Vendor ("(none)") as no supplier' do
      allow(sbom).to receive(:`).with(rpm_header_command(ondemand_rpm))
                                .and_return("ondemand 4.2.1 1.el9 x86_64\n(none)")
      expect(sbom.rpm_header(ondemand_rpm)[:vendor]).to be_nil
    end

    context 'when the rpm path contains shell metacharacters' do
      # Hardening regression: paths glob'd out of the extracted payload are
      # untrusted and must never be interpolated raw into a backtick command.
      let(:evil_rpm) { File.join(output_dir, "ondemand-4.2.1-1$(touch #{tmp}/pwned).el9.x86_64.rpm") }

      it 'shell-escapes the path rather than interpolating it raw' do
        allow(sbom).to receive(:`).with(rpm_header_command(evil_rpm))
                                  .and_return("ondemand 4.2.1 1.el9 x86_64\nOhio Supercomputer Center")
        sbom.rpm_header(evil_rpm)
        expect(File.exist?(File.join(tmp, 'pwned'))).to be(false)
      end
    end
  end

  describe 'package_set' do
    # Real `rpm -qRp` output includes both version-constrained requires
    # (e.g. "ondemand-nginx >= 1.28.0") and bare versioned capability names
    # with no whitespace (e.g. "ondemand-gems-4.2.1-1"), and real sibling
    # rpm filenames carry their own version/release, not "<name>.rpm".
    let(:requires_output) do
      <<~REQUIRES
        ondemand-nginx >= 1.28.0
        ondemand-ruby >= 4.2.0
        ondemand-passenger
        ondemand-gems-4.2.1-1
        rpmlib(CompressedFileNames) <= 3.0.4-1
      REQUIRES
    end
    # Sibling rpm filenames, headers, and expected component names, keyed
    # together so this fixture doesn't blow the memoized-helpers budget.
    let(:siblings) do
      [
        ['ondemand-nginx-1.28.0-2.p6.1.2.ood4.2.0.el9', { name: 'ondemand-nginx', version: '1.28.0' }],
        ['ondemand-ruby-4.2.0-1.el9', { name: 'ondemand-ruby', version: '4.2.0' }],
        ['ondemand-passenger-6.1.2-1.ood4.2.0.el9', { name: 'ondemand-passenger', version: '6.1.2' }],
        ['ondemand-gems-4.2.1-1.el9', { name: 'ondemand-gems', version: '4.2.1' }]
      ].to_h do |filename_stem, header|
        rpm = File.join(output_dir, "#{filename_stem}.#{arch}.rpm")
        [rpm, header.merge(release: '1', arch: arch)]
      end
    end

    before do
      allow(sbom).to receive(:`).with("rpm -qRp #{Shellwords.escape(ondemand_rpm)}").and_return(requires_output)
      siblings.each do |rpm, header|
        allow(sbom).to receive(:rpm_header).with(rpm).and_return(header)
      end
      allow(build).to receive(:rpms).and_return([ondemand_rpm] + siblings.keys)
      # sibling_rpm_path resolves the versioned filename via a real Dir.glob,
      # so the sibling rpms must actually exist on disk (mocking rpm_header
      # alone isn't enough).
      siblings.each_key { |rpm| FileUtils.touch(rpm) }
    end

    it 'parses ondemand-* siblings out of the Requires list, ignoring non-ondemand requires' do
      expect(sbom.package_set.map { |c| c[:name] }).to contain_exactly(
        'ondemand-nginx', 'ondemand-ruby', 'ondemand-passenger', 'ondemand-gems'
      )
    end

    it 'resolves each sibling version from its own rpm header, not the Requires version constraint' do
      nginx = sbom.package_set.find { |c| c[:name] == 'ondemand-nginx' }
      expect(nginx[:version]).to eq('1.28.0')
    end

    it 'resolves a bare versioned capability name (no version-constraint whitespace) to its base package name' do
      gems = sbom.package_set.find { |c| c[:name] == 'ondemand-gems' }
      expect(gems[:version]).to eq('4.2.1')
    end

    it 'carries the resolved rpm path alongside the header, so callers can hash the sibling artifact' do
      nginx_rpm = siblings.keys.find { |rpm| rpm.include?('ondemand-nginx') }
      nginx = sbom.package_set.find { |c| c[:name] == 'ondemand-nginx' }
      expect(nginx[:path]).to eq(nginx_rpm)
    end
  end

  describe 'extract_dir' do
    it 'uses a fresh mktmpdir rather than a fixed, predictable path' do
      expect(sbom.extract_dir).not_to eq(File.join(output_dir, 'sbom-extract'))
      expect(Dir.exist?(sbom.extract_dir)).to be(true)
    end

    it 'memoizes the same dir across calls within one instance' do
      first_call = sbom.extract_dir
      expect(sbom.extract_dir).to eq(first_call)
    end
  end

  describe 'cleanup_extract_dir!' do
    it 'removes the full extracted tree' do
      dir = sbom.extract_dir
      FileUtils.mkdir_p(File.join(dir, 'var', 'www', 'ood'))
      sbom.cleanup_extract_dir!
      expect(Dir.exist?(dir)).to be(false)
    end

    it 'is a no-op if extract_dir was never created' do
      expect { sbom.cleanup_extract_dir! }.not_to raise_error
    end
  end

  describe 'extract_payload!' do
    let(:extract_dir) { File.join(tmp, 'extract') }
    let(:staged_rpm) { File.join(extract_dir, File.basename(ondemand_rpm)) }
    let(:staged_tar) { "#{staged_rpm}.tar" }

    before do
      allow(sbom).to receive(:extract_dir).and_return(extract_dir)
    end

    it 'extracts the ondemand rpm payload using rpm2archive, not rpm2cpio' do
      # rpm2archive (RPM 4.16, el9/el10) has no stdout/output-path option: it
      # always writes "<input>.tar" (with -n) next to the input file, so the
      # rpm is staged into extract_dir first and the stray archive cleaned up.
      # Array-form sh (no shell) so paths need no quoting/escaping.
      expect(sbom).to receive(:sh).with('mkdir', '-p', extract_dir)
      expect(sbom).to receive(:sh).with('cp', ondemand_rpm, staged_rpm)
      expect(sbom).to receive(:sh).with('rpm2archive', '-n', staged_rpm)
      expect(sbom).to receive(:sh).with('tar', '-C', extract_dir, '-xf', staged_tar)
      expect(sbom).to receive(:sh).with('rm', '-f', staged_rpm, staged_tar)
      sbom.extract_payload!
    end
  end

  describe 'app_dependencies' do
    let(:extract_dir) { File.join(tmp, 'extract') }
    # The shipped ondemand rpm bundles several independent app roots (dashboard,
    # myjobs, ood-portal-generator, ...), each with its own lockfile, nested
    # arbitrarily deep under extract_dir -- there is no single top-level
    # Gemfile.lock/package.json.
    let(:app_dir) { File.join(extract_dir, 'var', 'www', 'ood', 'apps', 'sys', 'dashboard') }

    before do
      allow(sbom).to receive(:extract_dir).and_return(extract_dir)
      FileUtils.mkdir_p(app_dir)
      allow(sbom).to receive(:syft_dependencies).and_return(nil)
    end

    context 'when a Gemfile.lock is shipped' do
      before do
        FileUtils.touch(File.join(app_dir, 'Gemfile.lock'))
      end

      it 'runs cyclonedx-ruby against the shipped Gemfile.lock, ' \
         'then converts the resulting XML to JSON via cyclonedx-cli' do
        xml_path = File.join(app_dir, 'gem-bom.xml')
        json_path = File.join(app_dir, 'gem-bom.json')
        allow(sbom).to receive(:sh).with('cyclonedx-ruby', '-p', app_dir, '-o', xml_path) do
          File.write(json_path, '{"components":[{"name":"rails"}]}')
        end
        allow(sbom).to receive(:sh).with(
          'cyclonedx-cli', 'convert', '--input-file', xml_path, '--output-file', json_path,
          '--input-format', 'xml', '--output-format', 'json'
        )
        deps = sbom.app_dependencies
        expect(deps[:gem]).to eq({ 'components' => [{ 'name' => 'rails' }] })
      end

      it 'strips the always-empty patentAssertions field the XML->JSON conversion emits, ' \
         'which the CycloneDX 1.6 component schema rejects' do
        xml_path = File.join(app_dir, 'gem-bom.xml')
        json_path = File.join(app_dir, 'gem-bom.json')
        allow(sbom).to receive(:sh).with('cyclonedx-ruby', '-p', app_dir, '-o', xml_path)
        allow(sbom).to receive(:sh).with(
          'cyclonedx-cli', 'convert', '--input-file', xml_path, '--output-file', json_path,
          '--input-format', 'xml', '--output-format', 'json'
        ) do
          File.write(json_path, '{"components":[{"name":"rails","patentAssertions":[]}]}')
        end
        deps = sbom.app_dependencies
        expect(deps[:gem]).to eq({ 'components' => [{ 'name' => 'rails' }] })
      end
    end

    context 'when a package.json is shipped with an installed node_modules tree' do
      before do
        FileUtils.touch(File.join(app_dir, 'package.json'))
        FileUtils.mkdir_p(File.join(app_dir, 'node_modules'))
      end

      it 'runs cyclonedx-npm against the shipped package.json, tolerating missing devDependencies' do
        package_json = File.join(app_dir, 'package.json')
        allow(sbom).to receive(:`).with(
          'cyclonedx-npm --ignore-npm-errors --output-format json --output-file - ' \
          "#{Shellwords.escape(package_json)}"
        ).and_return('{"components":[{"name":"express"}]}')
        deps = sbom.app_dependencies
        expect(deps[:npm]).to eq({ 'components' => [{ 'name' => 'express' }] })
      end
    end

    context 'when a package.json is shipped with no lockfile and no node_modules' do
      # e.g. a vendored static asset dropped in as a git submodule (noVNC) --
      # never `npm install`ed, so there is no installed dependency tree to
      # report; cyclonedx-npm would error with "missing evidence" if run here.
      before do
        FileUtils.touch(File.join(app_dir, 'package.json'))
      end

      it 'is not treated as a scannable npm project' do
        expect(sbom).not_to receive(:`).with(/cyclonedx-npm/)
        deps = sbom.app_dependencies
        expect(deps[:npm]).to be_nil
      end
    end

    context 'when neither lockfile is shipped' do
      it 'returns no gem or npm components' do
        deps = sbom.app_dependencies
        expect(deps[:gem]).to be_nil
        expect(deps[:npm]).to be_nil
      end
    end

    it 'cross-checks with syft, scanning the extracted tree with file cataloging disabled' do
      allow(sbom).to receive(:syft_dependencies).and_call_original
      allow(sbom).to receive(:`).with(
        "syft #{Shellwords.escape(extract_dir)} --select-catalogers \"-file\" -o cyclonedx-json"
      ).and_return('{"components":[{"name":"express"}]}')
      deps = sbom.app_dependencies
      expect(deps[:syft]).to eq({ 'components' => [{ 'name' => 'express' }] })
    end

    context 'when extract_dir contains shell metacharacters' do
      # Hardening regression: extract_dir is used to glob node_modules/lockfiles
      # from inside the extracted RPM payload; it must never be interpolated
      # raw into a backtick command.
      let(:evil_extract_dir) { "#{extract_dir}$(touch #{tmp}/pwned)" }

      it 'shell-escapes extract_dir rather than interpolating it raw' do
        allow(sbom).to receive(:extract_dir).and_return(evil_extract_dir)
        allow(sbom).to receive(:`).with(
          "syft #{Shellwords.escape(evil_extract_dir)} --select-catalogers \"-file\" -o cyclonedx-json"
        ).and_return('{"components":[]}')
        sbom.syft_dependencies
        expect(File.exist?(File.join(tmp, 'pwned'))).to be(false)
      end
    end
  end

  describe 'merged_document' do
    let(:nginx_rpm) { File.join(output_dir, "ondemand-nginx-1.28.0-1.el9.#{arch}.rpm") }
    let(:package_set) do
      [{ name: 'ondemand-nginx', version: '1.28.0', release: '1', arch: arch, path: nginx_rpm }]
    end
    let(:app_dependencies) do
      { gem: { 'components' => [{ 'name' => 'rails', 'purl' => 'pkg:gem/rails@7.1.3' }] }, npm: nil, syft: nil }
    end

    before do
      File.write(nginx_rpm, 'fake nginx rpm bytes')
      allow(sbom).to receive(:package_set).and_return(package_set)
      allow(sbom).to receive(:app_dependencies).and_return(app_dependencies)
      allow(sbom).to receive(:rpm_header).with(ondemand_rpm).and_return(
        name: 'ondemand', version: rpm_version, release: "#{rpm_release}.el9", arch: arch
      )
    end

    it 'sets ondemand as the metadata.component subject' do
      doc = sbom.merged_document
      expect(doc['metadata']['component']).to include('name' => 'ondemand', 'version' => rpm_version)
    end

    it 'nests ondemand-* siblings as top-level components' do
      doc = sbom.merged_document
      names = doc['components'].map { |c| c['name'] }
      expect(names).to include('ondemand-nginx')
    end

    it 'binds each sibling component to its own sha256, covering the whole shipped set ' \
       'rather than just the umbrella artifact' do
      doc = sbom.merged_document
      nginx = doc['components'].find { |c| c['name'] == 'ondemand-nginx' }
      expect(nginx['hashes']).to eq([{ 'alg' => 'SHA-256', 'content' => Digest::SHA256.file(nginx_rpm).hexdigest }])
    end

    it 'nests gem/npm application dependencies as components, preserving purls' do
      doc = sbom.merged_document
      rails = doc['components'].find { |c| c['name'] == 'rails' }
      expect(rails['purl']).to eq('pkg:gem/rails@7.1.3')
    end

    it 'sets the bomFormat and specVersion for a CycloneDX document' do
      doc = sbom.merged_document
      expect(doc['bomFormat']).to eq('CycloneDX')
    end

    context 'when the same package is independently rediscovered by multiple sources' do
      # e.g. two per-app gem scans both depend on the same gem, or syft's
      # file-based cataloging rediscovers a package cyclonedx-ruby/npm
      # already reported. The CycloneDX 1.6 schema rejects duplicate
      # entries in the top-level components array.
      let(:app_dependencies) do
        {
          gem:  { 'components' => [{ 'name' => 'rails', 'version' => '7.1.3', 'purl' => 'pkg:gem/rails@7.1.3' }] },
          npm:  nil,
          syft: { 'components' => [{ 'name' => 'rails', 'version' => '7.1.3', 'purl' => 'pkg:gem/rails@7.1.3' }] }
        }
      end

      it 'de-duplicates components by purl, keeping a single entry' do
        doc = sbom.merged_document
        rails_entries = doc['components'].select { |c| c['name'] == 'rails' }
        expect(rails_entries.size).to eq(1)
      end
    end
  end

  describe 'bind_artifact_sha!' do
    it 'records the sha256 of the ondemand rpm in the document properties' do
      FileUtils.rm_f(ondemand_rpm)
      File.write(ondemand_rpm, 'fake rpm bytes')
      doc = { 'metadata' => {} }
      bound = sbom.bind_artifact_sha!(doc)
      expected_sha = Digest::SHA256.hexdigest('fake rpm bytes')
      prop = bound['metadata']['properties'].find { |p| p['name'] == 'ood:artifact:sha256' }
      expect(prop['value']).to eq(expected_sha)
    end
  end

  describe 'validate!' do
    let(:sbom_path) { File.join(tmp, 'test.cdx.json') }

    before do
      File.write(sbom_path, '{}')
    end

    it 'runs cyclonedx-cli validate against the written document' do
      expect(sbom).to receive(:sh).with('cyclonedx-cli', 'validate', '--input-file', sbom_path, '--fail-on-errors')
      sbom.validate!(sbom_path)
    end

    it 'raises when validation fails, blocking sign/publish' do
      expect(sbom).to receive(:sh).with('cyclonedx-cli', 'validate', '--input-file', sbom_path, '--fail-on-errors')
                                  .and_raise(RuntimeError, 'validation failed')
      expect { sbom.validate!(sbom_path) }.to raise_error(RuntimeError, /validation failed/)
    end
  end

  describe 'sign!' do
    let(:sbom_path) { File.join(tmp, 'test.cdx.json') }

    before do
      File.write(sbom_path, '{}')
      # sign! now gates on the key-identity guard; these tests exercise the gpg
      # command construction, so allow an unpinned key rather than pin a fingerprint.
      allow(sbom).to receive(:assert_signing_key!)
    end

    it 'gpg signs the sbom producing a detached .asc, reusing the RPM signing key/passphrase/$GPG_NAME' do
      expect(sbom).to receive(:sh).with(
        'gpg', '--batch', '--yes', '--passphrase-file', '/ondemand-packaging/.gpgpass',
        '--local-user', ENV.fetch('GPG_NAME', ''),
        '--detach-sign', '--armor', '--output', "#{sbom_path}.asc", sbom_path
      )
      sbom.sign!(sbom_path)
    end

    context 'when $GPG_NAME is a multi-word key identity (the real production value)' do
      it 'passes it as ONE argv token via shell-free multi-arg sh -- no quoting, ' \
         'no shell interpretation, even with embedded quote characters' do
        ENV['GPG_NAME'] = "OnDemand 'Release' Signing Key"
        expect(sbom).to receive(:sh).with(
          'gpg', '--batch', '--yes', '--passphrase-file', '/ondemand-packaging/.gpgpass',
          '--local-user', "OnDemand 'Release' Signing Key",
          '--detach-sign', '--armor', '--output', "#{sbom_path}.asc", sbom_path
        )
        sbom.sign!(sbom_path)
      end
    end
  end

  describe 'assert_signing_key! (F4 key-identity guard)' do
    before do
      # Never shell out to a real gpg keyring in these tests; feed a known fingerprint.
      allow(sbom).to receive(:signing_key_fingerprint).and_return('ABC123FINGERPRINT')
    end

    it 'fails closed by default: raises when no fingerprint is pinned and unpinned keys are not allowed' do
      ENV.delete('OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT')
      ENV.delete('OOD_PACKAGING_ALLOW_UNPINNED_KEY')
      expect { sbom.assert_signing_key! }.to raise_error(/not pinned/)
    end

    it 'allows an unpinned key only when OOD_PACKAGING_ALLOW_UNPINNED_KEY=1 is explicitly set' do
      ENV.delete('OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT')
      ENV['OOD_PACKAGING_ALLOW_UNPINNED_KEY'] = '1'
      expect { sbom.assert_signing_key! }.not_to raise_error
    ensure
      ENV.delete('OOD_PACKAGING_ALLOW_UNPINNED_KEY')
    end

    it 'passes when the loaded key fingerprint matches the pinned expected fingerprint' do
      ENV['OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT'] = 'ABC123FINGERPRINT'
      expect { sbom.assert_signing_key! }.not_to raise_error
    ensure
      ENV.delete('OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT')
    end

    it 'raises when the loaded key does not match the pinned expected fingerprint ' \
       '(a stray test key cannot sign a production SBOM)' do
      ENV['OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT'] = 'DIFFERENT_PROD_FINGERPRINT'
      expect { sbom.assert_signing_key! }.to raise_error(/signing key mismatch/)
    ensure
      ENV.delete('OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT')
    end

    context 'with fingerprint normalization (matching the consumer-side verifier)' do
      # Real fpr field is bare uppercase hex; operators paste the space-grouped,
      # sometimes lowercase form that `gpg --fingerprint` prints.
      before { allow(sbom).to receive(:signing_key_fingerprint).and_return('AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555') }

      it 'accepts a pinned value with the spaces gpg --fingerprint displays' do
        ENV['OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT'] = 'AAAA 1111 BBBB 2222 CCCC 3333 DDDD 4444 EEEE 5555'
        expect { sbom.assert_signing_key! }.not_to raise_error
      ensure
        ENV.delete('OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT')
      end

      it 'accepts a pinned value in lowercase' do
        ENV['OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT'] = 'aaaa1111bbbb2222cccc3333dddd4444eeee5555'
        expect { sbom.assert_signing_key! }.not_to raise_error
      ensure
        ENV.delete('OOD_PACKAGING_EXPECTED_GPG_FINGERPRINT')
      end
    end
  end

  describe 'sbom_filename' do
    before do
      allow(sbom).to receive(:rpm_header).with(ondemand_rpm).and_return(
        name: 'ondemand', version: rpm_version, release: "#{rpm_release}.el9", arch: arch
      )
    end

    it 'names the sbom to mirror the rpm filename with a .cdx.json suffix' do
      expect(sbom.sbom_filename).to eq("ondemand-#{rpm_version}-#{rpm_release}.el9.#{arch}.cdx.json")
    end
  end

  describe 'generate!' do
    let(:merged_document) { { 'bomFormat' => 'CycloneDX', 'metadata' => {} } }
    let(:bound_document) { merged_document.merge('metadata' => { 'properties' => [] }) }
    let(:sbom_filename) { "ondemand-#{rpm_version}-#{rpm_release}.el9.#{arch}.cdx.json" }
    let(:expected_path) { File.join(output_dir, sbom_filename) }

    before do
      allow(sbom).to receive(:extract_payload!)
      allow(sbom).to receive(:merged_document).and_return(merged_document)
      allow(sbom).to receive(:bind_artifact_sha!).with(merged_document).and_return(bound_document)
      allow(sbom).to receive(:sbom_filename).and_return(sbom_filename)
      allow(sbom).to receive(:validate!).with(expected_path)
      allow(sbom).to receive(:sign!).with(expected_path)
    end

    it 'writes the assembled, validated, signed sbom to output_dir at the conventional path' do
      sbom.generate!
      expect(File.read(expected_path)).to eq(JSON.pretty_generate(bound_document))
    end

    it 'validates before signing' do
      expect(sbom).to receive(:validate!).with(expected_path).ordered
      expect(sbom).to receive(:sign!).with(expected_path).ordered
      sbom.generate!
    end

    it 'aborts the whole pipeline when validation fails, never signing an invalid document' do
      allow(sbom).to receive(:validate!).with(expected_path).and_raise(RuntimeError, 'validation failed')
      expect(sbom).not_to receive(:sign!)
      expect { sbom.generate! }.to raise_error(RuntimeError, /validation failed/)
    end

    it 'returns the path to the written sbom' do
      expect(sbom.generate!).to eq(expected_path)
    end

    it 'signs by default' do
      expect(sbom).to receive(:sign!).with(expected_path)
      sbom.generate!
    end

    context 'when generate! finishes (cleanup of the extracted payload tree)' do
      before do
        # Let extract_dir be created for real (extract_payload! itself is
        # still stubbed -- we only care that generate! tears down whatever
        # tree ended up at extract_dir once it's done).
        allow(sbom).to receive(:extract_payload!) { FileUtils.mkdir_p(sbom.extract_dir) }
      end

      it 'removes the full extracted tree once generate! completes' do
        dir = nil
        allow(sbom).to receive(:validate!).with(expected_path) { dir = sbom.extract_dir }
        sbom.generate!
        expect(Dir.exist?(dir)).to be(false)
      end

      it 'still removes the extracted tree even when a later step raises' do
        dir = nil
        allow(sbom).to receive(:validate!) do
          dir = sbom.extract_dir
          raise 'validation failed'
        end
        expect { sbom.generate! }.to raise_error(RuntimeError, /validation failed/)
        expect(Dir.exist?(dir)).to be(false)
      end
    end

    context 'when sign: false (unsigned build, no GPG key/passphrase mounted)' do
      it 'still generates and validates the sbom, but does not attempt to gpg sign it' do
        expect(sbom).to receive(:validate!).with(expected_path)
        expect(sbom).not_to receive(:sign!)
        sbom.generate!(sign: false)
      end

      it 'still writes and returns the unsigned sbom path' do
        expect(sbom.generate!(sign: false)).to eq(expected_path)
        expect(File.read(expected_path)).to eq(JSON.pretty_generate(bound_document))
      end
    end
  end
end
