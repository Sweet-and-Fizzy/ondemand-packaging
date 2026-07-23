# frozen_string_literal: true

require 'spec_helper'
require 'open3'
require 'tmpdir'
require 'json'
require 'digest'

# Thin coverage of the bin/verify-sbom CLI wrapper itself (argument parsing, exit
# codes, flag threading). The verification LOGIC is covered by sbom_verifier_spec;
# here we only confirm the script wires the CLI to SbomVerifier and maps the
# boolean to an exit code, and fails closed on bad invocation.
describe 'bin/verify-sbom' do # rubocop:disable RSpec/DescribeClass -- describes a CLI script, not a class
  let(:bin) { File.expand_path('../../bin/verify-sbom', __dir__) }
  let(:tmp) { Dir.mktmpdir }
  let(:sbom_path) { File.join(tmp, 'ondemand-4.2.1-1.el9.x86_64.cdx.json') }

  after { FileUtils.remove_entry(tmp) }

  def run(*args)
    Open3.capture3(RbConfig.ruby, bin, *args)
  end

  it 'exits 2 with usage when no SBOM path is given' do
    _out, err, status = run
    expect(status.exitstatus).to eq(2)
    expect(err).to match(/Usage: verify-sbom/)
  end

  it 'exits 1 (fails closed) when the SBOM has no detached signature' do
    File.write(sbom_path, JSON.pretty_generate({ 'bomFormat' => 'CycloneDX', 'components' => [] }))
    out, _err, status = run(sbom_path)
    expect(status.exitstatus).to eq(1)
    expect(out).to match(/FAILED/)
  end

  it 'exits 1 (fails closed) on a malformed SBOM document, not a crash' do
    File.write(sbom_path, '{ not valid json')
    File.write("#{sbom_path}.asc", 'signature placeholder')
    _out, _err, status = run(sbom_path)
    # No keyring, so the signature check fails first; either way this must be a
    # clean non-zero exit, never a Ruby traceback / signal.
    expect(status.exitstatus).to eq(1)
  end

  it 'accepts --fingerprint and --rpm-dir without erroring on argument parsing' do
    File.write(sbom_path, JSON.pretty_generate({ 'bomFormat' => 'CycloneDX', 'components' => [] }))
    _out, _err, status = run(sbom_path, '--fingerprint', 'ABCD1234', '--rpm-dir', tmp)
    # Verification still fails closed (no signature), but the flags parse cleanly
    # (exit 1 = ran and failed, not exit 2 = usage error).
    expect(status.exitstatus).to eq(1)
  end
end
