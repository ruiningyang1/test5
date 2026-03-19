for dir in /Users/Robocup/claude/repo/test3/*/; do
    git -C "$dir" config user.name "myntz"
    git -C "$dir" config user.email "myntz@proton.me"
    git -C "$dir" commit --amend --reset-author --no-edit
    echo "完成: $dir"
done

cd /Users/Robocup/claude/repo/test3
git init
git config user.name "myntz"
git config user.email "myntz@proton.me"