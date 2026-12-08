# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_nyx_global_optspecs
    string join \n data-dir= h/help V/version
end

function __fish_nyx_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_nyx_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_nyx_using_subcommand
    set -l cmd (__fish_nyx_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c nyx -n "__fish_nyx_needs_command" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_needs_command" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_needs_command" -s V -l version -d 'Print version'
complete -c nyx -n "__fish_nyx_needs_command" -f -a "init"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "daemon"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "status"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "unlock"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "lock"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "stop"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "vault"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "add"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "list"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "show"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "edit"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "rm"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "restore"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "history"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "code"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "gen"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "health"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "copy"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "import"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "read"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "inject"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "run"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "send"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "receive"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "request"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "pair"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "member"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "recovery"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "remote"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "sync"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "activity"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "approvals"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "approve"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "deny"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "passkey"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "approval"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "browser"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "native-host"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "completions"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "mcp"
complete -c nyx -n "__fish_nyx_needs_command" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand init" -l device -r
complete -c nyx -n "__fish_nyx_using_subcommand init" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand init" -l shamir -r
complete -c nyx -n "__fish_nyx_using_subcommand init" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand init" -l passphrase-stdin
complete -c nyx -n "__fish_nyx_using_subcommand init" -l fast-kdf
complete -c nyx -n "__fish_nyx_using_subcommand init" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand daemon" -l listen -r
complete -c nyx -n "__fish_nyx_using_subcommand daemon" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand daemon" -l lan
complete -c nyx -n "__fish_nyx_using_subcommand daemon" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand status" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand status" -l json
complete -c nyx -n "__fish_nyx_using_subcommand status" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand unlock" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand unlock" -l passphrase-stdin
complete -c nyx -n "__fish_nyx_using_subcommand unlock" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand lock" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand lock" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand stop" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand stop" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand vault; and not __fish_seen_subcommand_from list create compact help" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand vault; and not __fish_seen_subcommand_from list create compact help" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand vault; and not __fish_seen_subcommand_from list create compact help" -f -a "list"
complete -c nyx -n "__fish_nyx_using_subcommand vault; and not __fish_seen_subcommand_from list create compact help" -f -a "create"
complete -c nyx -n "__fish_nyx_using_subcommand vault; and not __fish_seen_subcommand_from list create compact help" -f -a "compact"
complete -c nyx -n "__fish_nyx_using_subcommand vault; and not __fish_seen_subcommand_from list create compact help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand vault; and __fish_seen_subcommand_from list" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand vault; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand vault; and __fish_seen_subcommand_from create" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand vault; and __fish_seen_subcommand_from create" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand vault; and __fish_seen_subcommand_from compact" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand vault; and __fish_seen_subcommand_from compact" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand vault; and __fish_seen_subcommand_from compact" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand vault; and __fish_seen_subcommand_from help" -f -a "list"
complete -c nyx -n "__fish_nyx_using_subcommand vault; and __fish_seen_subcommand_from help" -f -a "create"
complete -c nyx -n "__fish_nyx_using_subcommand vault; and __fish_seen_subcommand_from help" -f -a "compact"
complete -c nyx -n "__fish_nyx_using_subcommand vault; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand add" -l kind -r
complete -c nyx -n "__fish_nyx_using_subcommand add" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand add" -s f -l field -d 'Field entries as KEY=VALUE (use KEY=- to read from stdin)' -r
complete -c nyx -n "__fish_nyx_using_subcommand add" -s t -l tag -r
complete -c nyx -n "__fish_nyx_using_subcommand add" -l expires -r
complete -c nyx -n "__fish_nyx_using_subcommand add" -l rotate-days -r
complete -c nyx -n "__fish_nyx_using_subcommand add" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand add" -l favorite
complete -c nyx -n "__fish_nyx_using_subcommand add" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand list" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand list" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand list" -l deleted
complete -c nyx -n "__fish_nyx_using_subcommand list" -l json
complete -c nyx -n "__fish_nyx_using_subcommand list" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand show" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand show" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand show" -l reveal
complete -c nyx -n "__fish_nyx_using_subcommand show" -l json
complete -c nyx -n "__fish_nyx_using_subcommand show" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand edit" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand edit" -l title -r
complete -c nyx -n "__fish_nyx_using_subcommand edit" -s f -l field -r
complete -c nyx -n "__fish_nyx_using_subcommand edit" -l favorite -r -f -a "true\t''
false\t''"
complete -c nyx -n "__fish_nyx_using_subcommand edit" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand edit" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand rm" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand rm" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand rm" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand restore" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand restore" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand restore" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand history" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand history" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand history" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand code" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand code" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand code" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand gen" -s l -l length -r
complete -c nyx -n "__fish_nyx_using_subcommand gen" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand gen" -l no-symbols
complete -c nyx -n "__fish_nyx_using_subcommand gen" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand health" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand health" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand health" -l hibp -d 'Opt-in Have I Been Pwned k-anonymity check (5-char SHA-1 prefixes only)'
complete -c nyx -n "__fish_nyx_using_subcommand health" -l json
complete -c nyx -n "__fish_nyx_using_subcommand health" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand copy" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand copy" -l field -r
complete -c nyx -n "__fish_nyx_using_subcommand copy" -l clear-after -r
complete -c nyx -n "__fish_nyx_using_subcommand copy" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand copy" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand import" -l key-file -r -F
complete -c nyx -n "__fish_nyx_using_subcommand import" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand import" -s t -l tag -r
complete -c nyx -n "__fish_nyx_using_subcommand import" -l resume -r
complete -c nyx -n "__fish_nyx_using_subcommand import" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand import" -l dry-run
complete -c nyx -n "__fish_nyx_using_subcommand import" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand read" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand read" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand inject" -s i -l input -r -F
complete -c nyx -n "__fish_nyx_using_subcommand inject" -s o -l output -r -F
complete -c nyx -n "__fish_nyx_using_subcommand inject" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand inject" -l force
complete -c nyx -n "__fish_nyx_using_subcommand inject" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand run" -l env -r
complete -c nyx -n "__fish_nyx_using_subcommand run" -l env-file -r -F
complete -c nyx -n "__fish_nyx_using_subcommand run" -l route -r
complete -c nyx -n "__fish_nyx_using_subcommand run" -l ssh-key -r
complete -c nyx -n "__fish_nyx_using_subcommand run" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand run" -l broker
complete -c nyx -n "__fish_nyx_using_subcommand run" -l tls
complete -c nyx -n "__fish_nyx_using_subcommand run" -l no-mask
complete -c nyx -n "__fish_nyx_using_subcommand run" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand send; and not __fish_seen_subcommand_from create ls revoke help" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand send; and not __fish_seen_subcommand_from create ls revoke help" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand send; and not __fish_seen_subcommand_from create ls revoke help" -f -a "create"
complete -c nyx -n "__fish_nyx_using_subcommand send; and not __fish_seen_subcommand_from create ls revoke help" -f -a "ls"
complete -c nyx -n "__fish_nyx_using_subcommand send; and not __fish_seen_subcommand_from create ls revoke help" -f -a "revoke"
complete -c nyx -n "__fish_nyx_using_subcommand send; and not __fish_seen_subcommand_from create ls revoke help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from create" -l file -r -F
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from create" -l title -r
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from create" -l note -r
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from create" -l ttl -r
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from create" -l opens -r
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from create" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from create" -l passphrase -d 'Prompt for a passphrase to lock the share content key'
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from create" -l serve -d 'Serve share live over the daemon\'s sync/send TLS listener (`nyx/send/1`)'
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from create" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from ls" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from ls" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from revoke" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from revoke" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from help" -f -a "create"
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from help" -f -a "ls"
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from help" -f -a "revoke"
complete -c nyx -n "__fish_nyx_using_subcommand send; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand receive" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand receive" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand request; and not __fish_seen_subcommand_from create fulfill open help" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand request; and not __fish_seen_subcommand_from create fulfill open help" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand request; and not __fish_seen_subcommand_from create fulfill open help" -f -a "create"
complete -c nyx -n "__fish_nyx_using_subcommand request; and not __fish_seen_subcommand_from create fulfill open help" -f -a "fulfill"
complete -c nyx -n "__fish_nyx_using_subcommand request; and not __fish_seen_subcommand_from create fulfill open help" -f -a "open"
complete -c nyx -n "__fish_nyx_using_subcommand request; and not __fish_seen_subcommand_from create fulfill open help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from create" -l title -r
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from create" -l ttl -r
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from create" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from create" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from fulfill" -l name -r
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from fulfill" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from fulfill" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from open" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from open" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from help" -f -a "create"
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from help" -f -a "fulfill"
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from help" -f -a "open"
complete -c nyx -n "__fish_nyx_using_subcommand request; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand pair; and not __fish_seen_subcommand_from start join help" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand pair; and not __fish_seen_subcommand_from start join help" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand pair; and not __fish_seen_subcommand_from start join help" -f -a "start"
complete -c nyx -n "__fish_nyx_using_subcommand pair; and not __fish_seen_subcommand_from start join help" -f -a "join"
complete -c nyx -n "__fish_nyx_using_subcommand pair; and not __fish_seen_subcommand_from start join help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand pair; and __fish_seen_subcommand_from start" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand pair; and __fish_seen_subcommand_from start" -l role -r
complete -c nyx -n "__fish_nyx_using_subcommand pair; and __fish_seen_subcommand_from start" -l listen -r
complete -c nyx -n "__fish_nyx_using_subcommand pair; and __fish_seen_subcommand_from start" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand pair; and __fish_seen_subcommand_from start" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand pair; and __fish_seen_subcommand_from join" -l expect-fp -r
complete -c nyx -n "__fish_nyx_using_subcommand pair; and __fish_seen_subcommand_from join" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand pair; and __fish_seen_subcommand_from join" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand pair; and __fish_seen_subcommand_from help" -f -a "start"
complete -c nyx -n "__fish_nyx_using_subcommand pair; and __fish_seen_subcommand_from help" -f -a "join"
complete -c nyx -n "__fish_nyx_using_subcommand pair; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand member; and not __fish_seen_subcommand_from list role remove rotate help" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand member; and not __fish_seen_subcommand_from list role remove rotate help" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand member; and not __fish_seen_subcommand_from list role remove rotate help" -f -a "list"
complete -c nyx -n "__fish_nyx_using_subcommand member; and not __fish_seen_subcommand_from list role remove rotate help" -f -a "role"
complete -c nyx -n "__fish_nyx_using_subcommand member; and not __fish_seen_subcommand_from list role remove rotate help" -f -a "remove"
complete -c nyx -n "__fish_nyx_using_subcommand member; and not __fish_seen_subcommand_from list role remove rotate help" -f -a "rotate"
complete -c nyx -n "__fish_nyx_using_subcommand member; and not __fish_seen_subcommand_from list role remove rotate help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from list" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from list" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from list" -l json
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from role" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from role" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from role" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from remove" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from remove" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from remove" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from rotate" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from rotate" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from rotate" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from help" -f -a "list"
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from help" -f -a "role"
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from help" -f -a "remove"
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from help" -f -a "rotate"
complete -c nyx -n "__fish_nyx_using_subcommand member; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and not __fish_seen_subcommand_from split combine rotate clear-fraud pin help" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and not __fish_seen_subcommand_from split combine rotate clear-fraud pin help" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and not __fish_seen_subcommand_from split combine rotate clear-fraud pin help" -f -a "split"
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and not __fish_seen_subcommand_from split combine rotate clear-fraud pin help" -f -a "combine"
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and not __fish_seen_subcommand_from split combine rotate clear-fraud pin help" -f -a "rotate"
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and not __fish_seen_subcommand_from split combine rotate clear-fraud pin help" -f -a "clear-fraud"
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and not __fish_seen_subcommand_from split combine rotate clear-fraud pin help" -f -a "pin"
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and not __fish_seen_subcommand_from split combine rotate clear-fraud pin help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from split" -s m -l threshold -r
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from split" -s n -l shares -r
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from split" -l mnemonic -r
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from split" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from split" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from combine" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from combine" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from rotate" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from rotate" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from rotate" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from clear-fraud" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from clear-fraud" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from clear-fraud" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from pin" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from pin" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from pin" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from help" -f -a "split"
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from help" -f -a "combine"
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from help" -f -a "rotate"
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from help" -f -a "clear-fraud"
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from help" -f -a "pin"
complete -c nyx -n "__fish_nyx_using_subcommand recovery; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand remote; and not __fish_seen_subcommand_from add add-s3 help" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand remote; and not __fish_seen_subcommand_from add add-s3 help" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand remote; and not __fish_seen_subcommand_from add add-s3 help" -f -a "add"
complete -c nyx -n "__fish_nyx_using_subcommand remote; and not __fish_seen_subcommand_from add add-s3 help" -f -a "add-s3"
complete -c nyx -n "__fish_nyx_using_subcommand remote; and not __fish_seen_subcommand_from add add-s3 help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add" -l pin-sha256 -r
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add" -l allow-insecure-loopback
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add" -l allow-private
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add-s3" -l endpoint -r
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add-s3" -l bucket -r
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add-s3" -l region -r
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add-s3" -l prefix -r
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add-s3" -l access-key-id -r
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add-s3" -l pin-sha256 -r
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add-s3" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add-s3" -l virtual-hosted
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add-s3" -l allow-insecure-loopback
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add-s3" -l allow-private
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from add-s3" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from help" -f -a "add"
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from help" -f -a "add-s3"
complete -c nyx -n "__fish_nyx_using_subcommand remote; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand sync; and not __fish_seen_subcommand_from peer remote auto help" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand sync; and not __fish_seen_subcommand_from peer remote auto help" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand sync; and not __fish_seen_subcommand_from peer remote auto help" -f -a "peer"
complete -c nyx -n "__fish_nyx_using_subcommand sync; and not __fish_seen_subcommand_from peer remote auto help" -f -a "remote"
complete -c nyx -n "__fish_nyx_using_subcommand sync; and not __fish_seen_subcommand_from peer remote auto help" -f -a "auto"
complete -c nyx -n "__fish_nyx_using_subcommand sync; and not __fish_seen_subcommand_from peer remote auto help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from peer" -l expect-fp -r
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from peer" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from peer" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from peer" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from remote" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from remote" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from remote" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from auto" -l interval -r
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from auto" -l remote -r
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from auto" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from auto" -l no-peers
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from auto" -l json
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from auto" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from help" -f -a "peer"
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from help" -f -a "remote"
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from help" -f -a "auto"
complete -c nyx -n "__fish_nyx_using_subcommand sync; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand activity" -l limit -r
complete -c nyx -n "__fish_nyx_using_subcommand activity" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand activity" -l json
complete -c nyx -n "__fish_nyx_using_subcommand activity" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand approvals" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand approvals" -l json
complete -c nyx -n "__fish_nyx_using_subcommand approvals" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand approve" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand approve" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand deny" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand deny" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and not __fish_seen_subcommand_from list rm help" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and not __fish_seen_subcommand_from list rm help" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and not __fish_seen_subcommand_from list rm help" -f -a "list"
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and not __fish_seen_subcommand_from list rm help" -f -a "rm"
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and not __fish_seen_subcommand_from list rm help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and __fish_seen_subcommand_from list" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and __fish_seen_subcommand_from list" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and __fish_seen_subcommand_from list" -l json
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and __fish_seen_subcommand_from list" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and __fish_seen_subcommand_from rm" -l vault -r
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and __fish_seen_subcommand_from rm" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and __fish_seen_subcommand_from rm" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and __fish_seen_subcommand_from help" -f -a "list"
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and __fish_seen_subcommand_from help" -f -a "rm"
complete -c nyx -n "__fish_nyx_using_subcommand passkey; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand approval; and not __fish_seen_subcommand_from status prompt policy help" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand approval; and not __fish_seen_subcommand_from status prompt policy help" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand approval; and not __fish_seen_subcommand_from status prompt policy help" -f -a "status"
complete -c nyx -n "__fish_nyx_using_subcommand approval; and not __fish_seen_subcommand_from status prompt policy help" -f -a "prompt"
complete -c nyx -n "__fish_nyx_using_subcommand approval; and not __fish_seen_subcommand_from status prompt policy help" -f -a "policy"
complete -c nyx -n "__fish_nyx_using_subcommand approval; and not __fish_seen_subcommand_from status prompt policy help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand approval; and __fish_seen_subcommand_from status" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand approval; and __fish_seen_subcommand_from status" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand approval; and __fish_seen_subcommand_from prompt" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand approval; and __fish_seen_subcommand_from prompt" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand approval; and __fish_seen_subcommand_from policy" -l mcp -r -f -a "on\t''
off\t''"
complete -c nyx -n "__fish_nyx_using_subcommand approval; and __fish_seen_subcommand_from policy" -l tainted -r -f -a "on\t''
off\t''"
complete -c nyx -n "__fish_nyx_using_subcommand approval; and __fish_seen_subcommand_from policy" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand approval; and __fish_seen_subcommand_from policy" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand approval; and __fish_seen_subcommand_from help" -f -a "status"
complete -c nyx -n "__fish_nyx_using_subcommand approval; and __fish_seen_subcommand_from help" -f -a "prompt"
complete -c nyx -n "__fish_nyx_using_subcommand approval; and __fish_seen_subcommand_from help" -f -a "policy"
complete -c nyx -n "__fish_nyx_using_subcommand approval; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand browser; and not __fish_seen_subcommand_from install uninstall never-save help" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand browser; and not __fish_seen_subcommand_from install uninstall never-save help" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand browser; and not __fish_seen_subcommand_from install uninstall never-save help" -f -a "install"
complete -c nyx -n "__fish_nyx_using_subcommand browser; and not __fish_seen_subcommand_from install uninstall never-save help" -f -a "uninstall"
complete -c nyx -n "__fish_nyx_using_subcommand browser; and not __fish_seen_subcommand_from install uninstall never-save help" -f -a "never-save"
complete -c nyx -n "__fish_nyx_using_subcommand browser; and not __fish_seen_subcommand_from install uninstall never-save help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from install" -l extension-id -r
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from install" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from install" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from uninstall" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from uninstall" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from never-save" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from never-save" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from never-save" -f -a "list"
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from never-save" -f -a "add"
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from never-save" -f -a "remove"
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from never-save" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from help" -f -a "install"
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from help" -f -a "uninstall"
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from help" -f -a "never-save"
complete -c nyx -n "__fish_nyx_using_subcommand browser; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand native-host" -l allow-extension -r
complete -c nyx -n "__fish_nyx_using_subcommand native-host" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand native-host" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand completions" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand completions" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand mcp" -l data-dir -d 'Override data directory (defaults to $NYX_DATA_DIR or ~/.local/share/nyx)' -r -F
complete -c nyx -n "__fish_nyx_using_subcommand mcp" -s h -l help -d 'Print help'
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "init"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "daemon"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "status"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "unlock"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "lock"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "stop"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "vault"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "add"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "list"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "show"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "edit"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "rm"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "restore"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "history"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "code"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "gen"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "health"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "copy"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "import"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "read"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "inject"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "run"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "send"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "receive"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "request"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "pair"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "member"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "recovery"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "remote"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "sync"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "activity"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "approvals"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "approve"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "deny"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "passkey"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "approval"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "browser"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "native-host"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "completions"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "mcp"
complete -c nyx -n "__fish_nyx_using_subcommand help; and not __fish_seen_subcommand_from init daemon status unlock lock stop vault add list show edit rm restore history code gen health copy import read inject run send receive request pair member recovery remote sync activity approvals approve deny passkey approval browser native-host completions mcp help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from vault" -f -a "list"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from vault" -f -a "create"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from vault" -f -a "compact"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from send" -f -a "create"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from send" -f -a "ls"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from send" -f -a "revoke"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from request" -f -a "create"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from request" -f -a "fulfill"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from request" -f -a "open"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from pair" -f -a "start"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from pair" -f -a "join"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from member" -f -a "list"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from member" -f -a "role"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from member" -f -a "remove"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from member" -f -a "rotate"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from recovery" -f -a "split"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from recovery" -f -a "combine"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from recovery" -f -a "rotate"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from recovery" -f -a "clear-fraud"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from recovery" -f -a "pin"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from remote" -f -a "add"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from remote" -f -a "add-s3"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from sync" -f -a "peer"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from sync" -f -a "remote"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from sync" -f -a "auto"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from passkey" -f -a "list"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from passkey" -f -a "rm"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from approval" -f -a "status"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from approval" -f -a "prompt"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from approval" -f -a "policy"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from browser" -f -a "install"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from browser" -f -a "uninstall"
complete -c nyx -n "__fish_nyx_using_subcommand help; and __fish_seen_subcommand_from browser" -f -a "never-save"
