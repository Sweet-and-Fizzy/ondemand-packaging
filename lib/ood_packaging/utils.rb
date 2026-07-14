# frozen_string_literal: true

require 'erb'

# Shared utility functions
module OodPackaging::Utils
  def proj_root
    File.expand_path(File.join(File.dirname(__FILE__), '../..'))
  end

  def tar
    @tar ||= begin
      `which gtar 1>/dev/null 2>&1`
      $CHILD_STATUS.success? ? 'gtar' : 'tar'
    end
  end

  def sed
    @sed ||= begin
      `which gsed 1>/dev/null 2>&1`
      $CHILD_STATUS.success? ? 'gsed' : 'sed'
    end
  end

  def podman_runtime?
    @podman_runtime ||= ENV['CONTAINER_RT'] == 'podman' || ENV['container'] == 'podman'
  end

  def docker_runtime?
    !podman_runtime?
  end

  def container_runtime
    podman_runtime? ? 'podman' : 'docker'
  end

  def rt_specific_flags
    if podman_runtime?
      # SELinux doesn't like it if you're mounting from $HOME
      [
        '--security-opt', 'label=disable'
      ]
    else
      ['--privileged', '--tty']
    end
  end

  def template_file(filename)
    cwd = File.expand_path(__dir__).to_s
    src = File.join(cwd, filename)
    dest = File.join(cwd, filename.gsub('.erb', ''))
    content = ERB.new(File.read(src), trim_mode: '-').result(binding)
    File.write(dest, content)
    dest
  end

  def ondemand_repo_version
    '4.2'
  end

  def ondemand_rpm_repo_baseurl
    "https://yum.osc.edu/ondemand/build/#{ondemand_repo_version}/web/#{dist}/\\$basearch/"
  end

  def ruby_version
    return '3.2' if dist == 'amzn2023'

    '3.3'
  end

  def ruby_package
    return "ruby#{ruby_version}" if dist == 'amzn2023'

    'ruby'
  end

  def nodejs_version
    '22'
  end

  def nodejs_package
    return "nodejs#{nodejs_version}" if dist == 'amzn2023'

    'nodejs'
  end

  def syft_version
    '1.46.0'
  end

  def cyclonedx_cli_version
    '0.32.0'
  end

  # sha256 checksums for the cyclonedx-cli v0.32.0 GitHub release binaries,
  # confirmed against the GitHub Releases API asset digests and by
  # independently downloading + hashing each binary locally (2026-07-14).
  # Keep this in lockstep with cyclonedx_cli_version above.
  def cyclonedx_cli_sha256
    {
      'x64'   => '454879e6a4a405c8a13bff49b8982adcb0596f3019b26b0811c66e4d7f0783e1',
      'arm64' => 'abf0b7c5648a5b127791d691cad41f004aceea27c75bb42c9572fdc9694770cf'
    }
  end

  def cyclonedx_ruby_gem_version
    '1.1.0'
  end

  def cyclonedx_npm_package_version
    '6.0.0'
  end

  def ctr_scripts_dir
    '/ondemand-packaging'
  end

  def ctr_gems_dir
    File.join(ctr_scripts_dir, 'gems')
  end

  def gpg_private_key
    File.join(ctr_scripts_dir, 'ondemand.sec')
  end

  def gpg_passphrase
    File.join(ctr_scripts_dir, '.gpgpass')
  end

  def ctr_user
    'ood'
  end

  def ctr_home
    File.join('/home', ctr_user)
  end

  def ctr_rpmmacros
    File.join(ctr_home, '.rpmmacros')
  end

  def ctr_gpg_dir
    File.join(ctr_home, '.gnupg')
  end
end
