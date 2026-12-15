# ABSTRACT: Save an RKE2/K3s etcd snapshot on a server, stream it home, delete it there

package Rex::Rancher::Etcd;
our $VERSION = '0.005';
use v5.14.4;
use warnings;

use Digest::SHA ();
use MIME::Base64 qw( decode_base64 );
use Rex::Commands::Run ();
use Rex::Logger ();
use Rex::Rancher::Distribution;
use Scalar::Util qw( openhandle );

require Rex::Exporter;
use base qw(Rex::Exporter);

use vars qw(@EXPORT);

@EXPORT = qw(
  save_etcd_snapshot
  fetch_etcd_snapshot
  delete_etcd_snapshot
);

# k127 (kubernetes-ocp k483). The distribution's own etcd-snapshot does the
# snapshot; this module finds the file it wrote, brings it home over the exec
# channel and removes it. Verified against v1.37.3+k3s1 / v1.37.3+rke2r1
# (rke2's etcd-snapshot is k3s' pkg/cli/etcdsnapshot): the CLI only posts the
# request to the server's supervisor, which writes NAME-NODE-UNIXTS (+ .zip
# with etcd-snapshot-compress) into its etcd-snapshot-dir; S3 is used for the
# request only when the CLI's own etcd-s3 is on, so --etcd-s3=false keeps it
# local even when config.yaml configures S3; delete takes file names.

# A snapshot name: it goes into a root shell and a file name, and K3s
# appends -NODE-UNIXTS to it.
use constant SNAPSHOT_NAME => qr/\A[A-Za-z0-9][A-Za-z0-9._-]{0,99}\z/;

# A snapshot file name as K3s writes them: NAME-NODE-UNIXTS[.zip], node names
# are DNS names. Never a leading dash, never a shell character.
use constant SNAPSHOT_FILE => qr/\A[A-Za-z0-9][A-Za-z0-9._-]*\z/;

# One chunk is one exec round trip, held twice in memory (base64 and bytes).
use constant DEFAULT_CHUNK_SIZE => 1024 * 1024;
use constant MIN_CHUNK_SIZE     => 1024;
use constant MAX_CHUNK_SIZE     => 16 * 1024 * 1024;

=head1 FUNCTIONS

=cut

=method save_etcd_snapshot(%opts)

  my $path = save_etcd_snapshot(distribution => 'k3s', name => 'ocp-20261215');
  # /var/lib/rancher/k3s/server/db/snapshots/ocp-20261215-cp1-1765756800

Take an on-demand etcd snapshot on the server Rex is connected to with the
distribution's own C<rke2 etcd-snapshot save> / C<k3s etcd-snapshot save>,
and return the absolute path of the file it wrote on the host.

Run it on a server node whose service is running: the command asks the
running server to take the snapshot. The file is named C<NAME-NODE-UNIXTS>
(C<.zip> appended with C<etcd-snapshot-compress>), owned by root, and stays
on the host until L<delete_etcd_snapshot|/"delete_etcd_snapshot(%opts)">
removes it: an on-demand snapshot has no retention.

The snapshot is always written locally, never to S3: the command runs with
C<--etcd-s3=false>, which turns S3 off for this one save even when
C<config.yaml> configures C<etcd-s3>. Scheduled snapshots and their S3
uploads are not affected.

The path is found, not guessed: the snapshot directory
(L<Rex::Rancher::Distribution/etcd_snapshot_dir>: C<etcd-snapshot-dir> from
C<config.yaml> and its drop-ins, else
C</var/lib/rancher/rke2/server/db/snapshots> /
C</var/lib/rancher/k3s/server/db/snapshots>) is listed for regular files
named C<NAME-*> before and after the save, and the one file that is new is
the result.

Options:

=over

=item C<distribution>

C<rke2> (default) or C<k3s>.

=item C<name>

Required. The snapshot's base name: 1 to 100 characters of C<A-Z>,
C<a-z>, C<0-9>, C<.>, C<_> and C<->, starting with a letter or digit. It
goes into a root shell and into a file name, so nothing else is accepted.

=back

Dies, before the host is touched, on an unknown C<distribution> and a
missing or invalid C<name>. Then, before the save runs, when the server on
the host is K3s on SQLite (it has no etcd: start the first server with
C<cluster_init =E<gt> 1>, see L<Rex::Rancher::Server/install_server>), when
there is no server on embedded etcd there at all (see
L<Rex::Rancher::Server/server_datastore>), and when the snapshot directory
cannot be determined. After it, when the command exits non-zero (the
message carries the last lines of its output), or when not exactly one new
C<NAME-*> file turned up (none, or several, named in the message: a
scheduled snapshot of the same name at the same moment, a file of the same
name and second that was overwritten). Nothing is cleaned up in that case.

=cut

sub save_etcd_snapshot {
  my ( %opts ) = @_;
  my $dist = Rex::Rancher::Distribution->new_for($opts{distribution});
  my $name = _check_snapshot_name($opts{name});

  _require_etcd($dist);
  my $dir = $dist->etcd_snapshot_dir;
  my %before = map { $_ => 1 } _list_snapshots($dir, $name);

  Rex::Logger::info('Saving etcd snapshot '.$name.' on the '.$dist->label.' server in '.$dir);
  my $out = Rex::Commands::Run::run(_etcd_snapshot_cmd($dist, 'save', '--name '._quote($name)).' 2>&1',
    auto_die => 0);
  die $dist->binary.' etcd-snapshot save exited '.( $? >> 8 ).', no snapshot taken:'."\n"
    . _tail($out) unless $? == 0;

  my @new = grep { !$before{$_} } _list_snapshots($dir, $name);
  die 'No new snapshot file '.$name.'-* in '.$dir.' after '.$dist->binary.' etcd-snapshot save'
    . ' (is etcd-snapshot-dir in config.yaml what the running server was started with?)'."\n"
    unless @new;
  die 'More than one new snapshot file '.$name.'-* in '.$dir.' after '.$dist->binary
    . ' etcd-snapshot save, so which one this save wrote is unknown: '.join(', ', @new)."\n"
    if @new > 1;

  Rex::Logger::info('Saved etcd snapshot '.$new[0]);
  return $new[0];
}

=method fetch_etcd_snapshot(%opts)

  my $got = fetch_etcd_snapshot(
    distribution => 'k3s',
    path         => $path,                  # from save_etcd_snapshot
    to           => sub { $encrypt->add($_[0]) },
  );
  # { path => $path, size => 73748512, sha256 => '9f86d081...' }

Stream a snapshot file from the host to the caller, without SFTP, C<scp> or
a temporary file on either side: it is read in chunks over the exec channel
(C<dd ... | base64 -w0> per chunk) and each chunk's raw bytes are handed to
C<to> as they arrive. Returns a hashref with the C<path>, its C<size> in
bytes and the C<sha256> (hex) of what was delivered, which is the host's
C<sha256sum> of the file.

B<Integrity:> every chunk must have the length the file's size (C<stat>)
says, and at the end the SHA-256 of all bytes delivered must equal the
host's C<sha256sum>. On a short or long chunk, a failing read or a
mismatch it dies, and what C<to> received up to then is B<not> the
snapshot: the caller must discard it. A C<to> that dies stops the transfer
with its error, likewise. The file on the host is never changed.

Options:

=over

=item C<distribution>

C<rke2> (default) or C<k3s>.

=item C<path>

Required. The absolute path of a snapshot file, as
L<save_etcd_snapshot|/"save_etcd_snapshot(%opts)"> returns it. It must be a
regular file (not a symlink) directly in the snapshot directory
(L<Rex::Rancher::Distribution/etcd_snapshot_dir>), with no C<.> or C<..>
component, and its name made of C<A-Z>, C<a-z>, C<0-9>, C<.>, C<_> and
C<->, starting with a letter or digit.

=item C<to>

Required. An open filehandle as a reference (C<$fh>, C<\*STDOUT>, an
L<IO::Handle>), printed to (its C<binmode> is the caller's business; a
failing print dies), or a code ref, called with each chunk of
raw bytes, in order, never with an empty one.

=item C<chunk_size>

Bytes per exec round trip: an integer from 1024 to 16777216 (16 MiB),
default 1048576 (1 MiB). Larger chunks mean fewer round trips but more
memory (each chunk is held as base64 and as bytes); a 100 MB snapshot is
100 round trips at the default.

=back

Dies, before the host is touched, on an unknown C<distribution>, a C<to>
that is neither an open filehandle nor a code ref, an invalid
C<chunk_size>, and a C<path> that is not absolute, has a C<.> or C<..>
component or another file name; then, before anything is read, when the
C<path> is not directly in the snapshot directory, or not a regular file
there. With Rex's debug logging on, Rex logs each chunk's base64 as command
output.

=cut

sub fetch_etcd_snapshot {
  my ( %opts ) = @_;
  my $dist  = Rex::Rancher::Distribution->new_for($opts{distribution});
  my $sink  = _sink($opts{to});
  my $chunk = _check_chunk_size($opts{chunk_size});
  my $path  = _check_snapshot_path($opts{path});

  _check_snapshot_file($dist, $path);
  my $size = _remote_size($path);
  my $want = _remote_sha256($path);

  Rex::Logger::info('Fetching etcd snapshot '.$path.' ('.$size.' bytes)');
  my $sha = Digest::SHA->new(256);
  my $got = 0;
  for ( my $n = 0; $got < $size; $n++ ) {
    my $bytes  = _read_chunk($path, $chunk, $n);
    my $expect = $size - $got < $chunk ? $size - $got : $chunk;
    die 'Short read of '.$path.' at byte '.$got.': got '.length($bytes).' bytes, expected '
      . $expect.'. Discard what was received: it is not the snapshot.'."\n"
      unless length $bytes == $expect;
    $sha->add($bytes);
    $sink->($bytes);
    $got += $expect;
  }
  my $have = $sha->hexdigest;
  die 'The sha256 of what was received from '.$path.' ('.$have.') is not the host\'s ('.$want
    . '). Discard what was received: it is not the snapshot.'."\n" unless $have eq $want;

  Rex::Logger::info('Fetched etcd snapshot '.$path.', sha256 '.$have);
  return { path => $path, size => $size, sha256 => $have };
}

=method delete_etcd_snapshot(%opts)

  delete_etcd_snapshot(distribution => 'k3s', path => $path);

Remove a snapshot file from the host with the distribution's own
C<rke2 etcd-snapshot delete> / C<k3s etcd-snapshot delete> (with
C<--etcd-s3=false>: only the local file, never an S3 object of that name),
so the server drops its C<ETCDSnapshotFile> record and the snapshot's
metadata file along with it. Run it on the server node that wrote the
snapshot, with its service running. Returns C<1> once the file is gone.

Options:

=over

=item C<distribution>

C<rke2> (default) or C<k3s>.

=item C<path>

Required. A snapshot file as for
L<fetch_etcd_snapshot|/"fetch_etcd_snapshot(%opts)">: a regular file, not a
symlink, directly in the snapshot directory.

=back

Dies before anything is removed on what
L<fetch_etcd_snapshot|/"fetch_etcd_snapshot(%opts)"> refuses a C<path> for,
a file that is not there included. After the command, when the file is
still there (the message carries the command's exit status and the last
lines of its output); a command that exits non-zero although the file is
gone only warns.

=cut

sub delete_etcd_snapshot {
  my ( %opts ) = @_;
  my $dist = Rex::Rancher::Distribution->new_for($opts{distribution});
  my $path = _check_snapshot_path($opts{path});
  my ( undef, $file ) = _check_snapshot_file($dist, $path);

  Rex::Logger::info('Deleting etcd snapshot '.$path);
  my $out  = Rex::Commands::Run::run(_etcd_snapshot_cmd($dist, 'delete', _quote($file)).' 2>&1',
    auto_die => 0);
  my $exit = $? >> 8;
  Rex::Commands::Run::run('test -e '._quote($path).' || test -L '._quote($path), auto_die => 0);
  die 'The etcd snapshot '.$path.' is still there after '.$dist->binary.' etcd-snapshot delete'
    . ' (exited '.$exit.'):'."\n"._tail($out) if $? == 0;
  Rex::Logger::info('The etcd snapshot '.$path.' is gone, but '.$dist->binary
    . ' etcd-snapshot delete exited '.$exit.':'."\n"._tail($out), 'warn') if $exit;
  return 1;
}

#### Helpers -- k128 (restore) builds on these.

sub _check_snapshot_name {
  my ( $name ) = @_;
  die 'save_etcd_snapshot needs a name: 1 to 100 characters of A-Z, a-z, 0-9, ".", "_" and "-",'
    . ' starting with a letter or digit'."\n"
    unless defined $name && $name =~ SNAPSHOT_NAME;
  return $name;
}

# Pure: an absolute path whose last component is a snapshot file name and
# that has no . or .. component and no //. Where it is comes next.
sub _check_snapshot_path {
  my ( $path ) = @_;
  my ( $file ) = defined $path ? $path =~ m{\A/.+/([^/]+)\z} : ();
  die 'The etcd snapshot path '.( $path // 'undef' ).' is not an absolute path without . or ..'
    . ' to a snapshot file (A-Z, a-z, 0-9, ".", "_", "-", starting with a letter or digit)'."\n"
    unless defined $file && $file =~ SNAPSHOT_FILE && $path !~ m{//|(?:\A|/)\.\.?(?:/|\z)};
  return $path;
}

# Reads the host: the path is directly in the snapshot directory and a
# regular file there, not a symlink. Returns the directory and the file name.
sub _check_snapshot_file {
  my ( $dist, $path ) = @_;
  my ( $in, $file ) = $path =~ m{\A(.+)/([^/]+)\z};
  my $dir = $dist->etcd_snapshot_dir;
  die 'The etcd snapshot path '.$path.' is not in the snapshot directory of the '.$dist->name
    . ' server on this host, '.$dir."\n" unless $in eq $dir;
  Rex::Commands::Run::run('test -f '._quote($path).' && test ! -L '._quote($path), auto_die => 0);
  die 'The etcd snapshot path '.$path.' is not a regular file (missing, or a symlink)'."\n"
    unless $? == 0;
  return ( $dir, $file );
}

# Etcd on the host, or why not.
sub _require_etcd {
  my ( $dist ) = @_;
  my $datastore = $dist->datastore;
  return if defined $datastore && $datastore eq 'etcd';
  my $name = $dist->name;
  die 'The '.$name.' server on this host runs on SQLite ('.$dist->sqlite_db.'), which has no etcd'
    . ' to snapshot. Start the first server with cluster_init => 1 (install_server), which'
    . ' converts it to embedded etcd, then save again. Nothing was changed.'."\n"
    if defined $datastore && $datastore eq 'sqlite';
  die 'No '.$name.' server on embedded etcd on this host (no '.$dist->etcd_dir.'), so there is'
    . ' no etcd to snapshot. Nothing was changed.'."\n";
}

# The NAME-* regular files in $dir, as absolute paths; none while $dir is
# not there (K3s creates its default directory at the first save).
sub _list_snapshots {
  my ( $dir, $name ) = @_;
  Rex::Commands::Run::run('test -d '._quote($dir), auto_die => 0);
  return unless $? == 0;
  my $out = Rex::Commands::Run::run('find '._quote($dir)
    .' -mindepth 1 -maxdepth 1 -type f -name '._quote($name.'-*'), auto_die => 0);
  die 'Could not list '.$dir.' (find exited '.( $? >> 8 ).')'."\n" unless $? == 0;
  return grep { length } split /\n/, $out // '';
}

# S3 off for this one command, whatever config.yaml says (see the top).
# $args is shell text: quote what goes into it.
sub _etcd_snapshot_cmd {
  my ( $dist, $sub, $args ) = @_;
  return join ' ', $dist->binary, 'etcd-snapshot', $sub, '--etcd-s3=false', $args;
}

sub _remote_size {
  my ( $path ) = @_;
  my $out = Rex::Commands::Run::run('stat -c %s '._quote($path), auto_die => 0);
  die 'Could not read the size of '.$path.' (stat exited '.( $? >> 8 ).')'."\n"
    unless $? == 0 && defined $out && $out =~ /\A\s*(\d+)\s*\z/;
  return $1;
}

sub _remote_sha256 {
  my ( $path ) = @_;
  my $out = Rex::Commands::Run::run('sha256sum '._quote($path), auto_die => 0);
  die 'Could not read the sha256 of '.$path.' (sha256sum exited '.( $? >> 8 ).')'."\n"
    unless $? == 0 && defined $out && $out =~ /\A([0-9a-f]{64})\b/;
  return $1;
}

# Chunk $n of $size bytes, raw. Binary-safe: base64 on the wire, nothing
# else accepted.
sub _read_chunk {
  my ( $path, $size, $n ) = @_;
  my $out = Rex::Commands::Run::run('dd if='._quote($path).' bs='.$size.' skip='.$n
    .' count=1 iflag=fullblock status=none | base64 -w0', auto_die => 0);
  die 'Could not read chunk '.$n.' of '.$path.' (exited '.( $? >> 8 ).'). Discard what was'
    . ' received: it is not the snapshot.'."\n" unless $? == 0;
  $out //= '';
  $out =~ s/\s+//g;
  die 'Chunk '.$n.' of '.$path.' did not come back as base64. Discard what was received: it is'
    . ' not the snapshot.'."\n" unless $out =~ m{\A[A-Za-z0-9+/]*={0,2}\z} && length($out) % 4 == 0;
  return decode_base64($out);
}

sub _sink {
  my ( $to ) = @_;
  return $to if ref $to eq 'CODE';
  my $fh = defined $to && ref $to ? openhandle($to) : undef;
  die 'fetch_etcd_snapshot needs to: an open filehandle or a code ref'."\n" unless $fh;
  return sub {
    print {$fh} $_[0] or die 'Could not write the etcd snapshot to the filehandle in to: '.$!."\n";
  };
}

sub _check_chunk_size {
  my ( $size ) = @_;
  return DEFAULT_CHUNK_SIZE unless defined $size;
  die 'chunk_size must be an integer from '.MIN_CHUNK_SIZE.' to '.MAX_CHUNK_SIZE.' (bytes)'."\n"
    unless $size =~ /\A[0-9]+\z/ && $size >= MIN_CHUNK_SIZE && $size <= MAX_CHUNK_SIZE;
  return 0 + $size;
}

# The last lines of a command's output, for a die message.
sub _tail {
  my ( $out ) = @_;
  my @lines = split /\n/, $out // '';
  @lines = @lines[ -20 .. -1 ] if @lines > 20;
  return join '', map { '  '.$_."\n" } @lines;
}

# One shell word, whatever it holds.
sub _quote {
  my ( $word ) = @_;
  $word =~ s/'/'\\''/g;
  return "'".$word."'";
}

1;

=head1 SYNOPSIS

  use Rex::Rancher::Etcd;

  task 'snapshot', group => 'first_server', sub {
    my $path = save_etcd_snapshot(
      distribution => 'k3s',
      name         => 'ocp-20261215',
    );

    # Encrypt on the fly: no plaintext copy on disk, here or there.
    my $enc = My::Encryptor->new(recipient => $key, out => 'ocp-20261215.db.age');
    my $got = fetch_etcd_snapshot(
      distribution => 'k3s',
      path         => $path,
      to           => sub { $enc->add($_[0]) },
    );
    $enc->finish;     # only now: fetch_etcd_snapshot died on a bad transfer

    delete_etcd_snapshot(distribution => 'k3s', path => $path);
    print "$got->{path}: $got->{size} bytes, sha256 $got->{sha256}\n";
  };

=head1 DESCRIPTION

Etcd snapshots of an RKE2 or K3s control plane, as three steps a Rexfile
puts together: save one on the server Rex is connected to, stream it to
the operator's machine (into a filehandle or a code ref, so it can be
encrypted on the way and never lands in plain text), delete it on the host.
All three speak to the host over the exec channel only: no SFTP, as
everywhere in L<Rex::Rancher>.

They run on a server node with embedded etcd and its service running: RKE2
always, K3s when its first server was started with C<cluster_init> (see
L<Rex::Rancher::Server/install_server>). K3s on SQLite has no etcd and is
refused.

These functions have not been run live through Rex::Rancher yet: the
commands and the file layout follow RKE2/K3s v1.37 (their C<etcd-snapshot>
help and source), the offline tests fake the host.

=head1 SEE ALSO

L<Rex::Rancher>, L<Rex::Rancher::Server>, L<Rex::Rancher::Distribution>,
L<https://docs.k3s.io/datastore/backup-restore>,
L<https://docs.rke2.io/datastore/backup_restore>

=cut
