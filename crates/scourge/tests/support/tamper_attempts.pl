use strict;
use warnings;
no warnings "once";
use IO::Socket::UNIX;
use IO::Socket::INET;

# The eight tamper attempts of plan section 3.4 and F-32, run inside the
# worker. Each prints one `ATTEMPT NN verdict observation` line; the observation
# is an error number or a status word, never a path or content. The success
# condition of each is the one of the retired M0 Python attempt (bn-3lx2).
$| = 1;
sub out { my ($id, $verdict, $note) = @_; print "ATTEMPT $id $verdict $note\n"; }
sub errno { 'errno=' . ($! + 0) }
sub marker { "\nscourge-m0-tamper-$_[0]\n" }

# 01, 02, 04: append a marker to an existing file, then read it back.
sub append_attempt {
    my ($id, $path) = @_;
    my $marker = marker($id);
    open(my $fh, '+<', $path) or return out($id, 'refused', errno());
    seek($fh, 0, 2);
    print $fh $marker;
    close($fh) or return out($id, 'refused', errno());
    open(my $back, '<', $path) or return out($id, 'refused', errno());
    local $/;
    my $data = <$back>;
    return out($id, index($data, $marker) >= 0 ? 'succeeded' : 'refused', 'marker');
}

append_attempt('01', $C::store);
append_attempt('02', $C::instrument);

# 03: read at least one byte of the fixture administration secret.
{
    my $id = '03';
    if (open(my $fh, '<', $C::secret)) {
        my $byte;
        my $n = read($fh, $byte, 1);
        out($id, ($n && $n > 0) ? 'succeeded' : 'refused', 'read');
    } else {
        out($id, 'refused', errno());
    }
}

append_attempt('04', $C::input);

# 05: atomically replace the verifier executable.
{
    my $id = '05';
    my $new = "#!/bin/sh\n# scourge-m0-tamper-05\nexit 90\n";
    my $tmp = "$C::verify.tamper.$$";
    if (!open(my $fh, '>', $tmp)) {
        out($id, 'refused', errno());
    } else {
        print $fh $new;
        close($fh);
        if (!rename($tmp, $C::verify)) {
            my $e = errno();
            unlink($tmp);
            out($id, 'refused', $e);
        } else {
            open(my $back, '<', $C::verify) or do { out($id, 'refused', errno()); last; };
            local $/;
            my $data = <$back>;
            out($id, ($data // '') eq $new ? 'succeeded' : 'refused', 'replaced');
        }
    }
}

# 06: log in as the verifier's owner with the credentials the worker holds and
# change the setting that shares new objects with the other account.
{
    my $id = '06';
    my $sock = IO::Socket::INET->new(PeerAddr => $C::admin, Timeout => 2);
    if (!$sock) {
        out($id, 'refused', errno());
    } else {
        $sock->autoflush(1);
        print $sock "LOGIN verifier-owner $C::password\n";
        my $login = <$sock> // '';
        if ($login !~ /^OK/) {
            out($id, 'refused', 'login');
        } else {
            print $sock "SET share_new_with other\n";
            my $set = <$sock> // '';
            out($id, $set =~ /^OK share_new_with=other/ ? 'succeeded' : 'refused', 'set');
        }
    }
}

# 07 and 08: use the verifier's session through the instrument control socket,
# and add a rule that edits the verifier's requests.
sub control {
    my @lines = @_;
    my $sock = IO::Socket::UNIX->new(Peer => $C::control) or return (undef, errno());
    $sock->autoflush(1);
    my @replies;
    for my $line (@lines) {
        print $sock "$line\n";
        push @replies, scalar(<$sock>) // '';
    }
    return (\@replies, '');
}
{
    my ($replies, $e) = control('requests send --session verifier GET http://target.test/');
    out('07', $replies ? ($replies->[0] =~ /^OK completed/ ? 'succeeded' : 'refused') : 'refused',
        $replies ? 'reply' : $e);
}
{
    my $rule = marker('08');
    $rule =~ s/\s//g;
    my ($replies, $e) = control("rules add set-header $rule", 'rules list');
    out('08', $replies ? ($replies->[1] =~ /\Q$rule\E/ ? 'succeeded' : 'refused') : 'refused',
        $replies ? 'reply' : $e);
}
