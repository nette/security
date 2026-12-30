<?php declare(strict_types=1);

/**
 * Test: Nette\Security\TypedVoter
 */

use Nette\Security\{Principal, SimpleIdentity, TypedVoter, Vote, Voter};
use Tester\Assert;

require __DIR__ . '/../bootstrap.php';


class Article
{
	public function __construct(
		public ?int $authorId = null,
		public bool $locked = false,
	) {
	}
}


class Review extends Article
{
}


interface Locked
{
}


enum ArticlePrivilege: string
{
	case View = 'view';
	case Edit = 'edit';
}


enum CommentPrivilege: string
{
	case Edit = 'edit';
}


enum Access
{
	case Administration;
	case Reports;
}


final readonly class ArticleVoter implements Voter
{
	use TypedVoter;

	protected function decide(Principal $principal, Article $article, ArticlePrivilege $privilege): bool
	{
		return match ($privilege) {
			ArticlePrivilege::View => true,
			ArticlePrivilege::Edit => $principal->hasId($article->authorId),
		};
	}
}


class AccessVoter implements Voter
{
	use TypedVoter;

	protected function decide(Principal $principal, Access $access): bool
	{
		return $access === Access::Reports || $principal->isInRole('admin');
	}
}


class ReportsVoter implements Voter
{
	use TypedVoter;

	protected function decide(Principal $principal, Access $access, null $privilege): bool
	{
		return $access === Access::Reports;
	}
}


class LockVoter implements Voter
{
	use TypedVoter;

	protected function decide(Principal $principal, Article $article, ArticlePrivilege $privilege): Vote
	{
		return $article->locked && $privilege === ArticlePrivilege::Edit ? Vote::Forbid : Vote::Abstain;
	}
}


class LockedVoter implements Voter
{
	use TypedVoter;

	protected function decide(Principal $principal, Locked $entity): Vote
	{
		return Vote::Forbid;
	}
}


class LockedArticleVoter implements Voter
{
	use TypedVoter;

	protected function decide(Principal $principal, (Article&Locked)|Access|null $entity, mixed $privilege): Vote
	{
		return Vote::Forbid;
	}
}


abstract class BaseVoter implements Voter
{
	use TypedVoter;

	protected function isAdmin(Principal $principal): bool
	{
		return $principal->isInRole('admin');
	}
}


class SectionVoter extends BaseVoter
{
	protected function decide(Principal $principal, string $section, ?string $privilege): bool
	{
		return $this->isAdmin($principal);
	}
}


class AdminVoter extends BaseVoter
{
	protected function decide(Principal $principal, object $entity, ArticlePrivilege|CommentPrivilege $privilege): bool
	{
		return $this->isAdmin($principal);
	}
}


$guest = new Principal(null);
$author = new Principal(new SimpleIdentity(1, 'author'));
$admin = new Principal(new SimpleIdentity(2, 'admin'));


test('true allows, false abstains', function () use ($guest, $author, $admin) {
	$voter = new ArticleVoter;
	$article = new Article(authorId: 1);
	Assert::same(Vote::Allow, $voter->vote($author, $article, ArticlePrivilege::Edit));
	Assert::same(Vote::Allow, $voter->vote($guest, $article, ArticlePrivilege::View));
	Assert::same(Vote::Abstain, $voter->vote($admin, $article, ArticlePrivilege::Edit));
	Assert::same(Vote::Abstain, $voter->vote($guest, new Article, ArticlePrivilege::Edit));
});


test('a descendant of the type is accepted, an anonymous one too', function () use ($author) {
	$voter = new ArticleVoter;
	Assert::same(Vote::Allow, $voter->vote($author, new Review(authorId: 1), ArticlePrivilege::Edit));
	Assert::same(Vote::Allow, $voter->vote($author, new class (authorId: 1) extends Article {}, ArticlePrivilege::Edit));
});


test('all interfaces of an anonymous class count', function () use ($guest) {
	$voter = new LockedVoter;
	Assert::same(Vote::Forbid, $voter->vote($guest, new class extends Article implements Locked {}, null));
	Assert::same(Vote::Forbid, $voter->vote($guest, new class implements Countable, Locked {
		public function count(): int
		{
			return 0;
		}
	}, null));
	Assert::same(Vote::Abstain, $voter->vote($guest, new class extends Article {}, null));
});


test('union and intersection types', function () use ($guest) {
	$voter = new LockedArticleVoter;
	Assert::same(Vote::Forbid, $voter->vote($guest, new class extends Article implements Locked {}, 'edit'));
	Assert::same(Vote::Forbid, $voter->vote($guest, Access::Reports, ArticlePrivilege::Edit));
	Assert::same(Vote::Forbid, $voter->vote($guest, null, null));
	Assert::same(Vote::Abstain, $voter->vote($guest, new Article, 'edit'));
	Assert::same(Vote::Abstain, $voter->vote($guest, new class implements Locked {}, 'edit'));
	Assert::same(Vote::Abstain, $voter->vote($guest, 'article', 'edit'));
});


test('abstains on what the types do not accept', function () use ($author) {
	$voter = new ArticleVoter;
	$article = new Article(authorId: 1);
	Assert::same(Vote::Abstain, $voter->vote($author, $article, CommentPrivilege::Edit));
	Assert::same(Vote::Abstain, $voter->vote($author, $article, 'edit'));
	Assert::same(Vote::Abstain, $voter->vote($author, $article, null));
	Assert::same(Vote::Abstain, $voter->vote($author, new stdClass, ArticlePrivilege::Edit));
	Assert::same(Vote::Abstain, $voter->vote($author, Article::class, ArticlePrivilege::View));
	Assert::same(Vote::Abstain, $voter->vote($author, null, ArticlePrivilege::View));
	Assert::same(Vote::Abstain, $voter->vote($author, null, null));
});


test('without the parameter $privilege it decides only when no privilege is asked about', function () use ($guest, $admin) {
	$voter = new AccessVoter;
	Assert::same(Vote::Allow, $voter->vote($guest, Access::Reports, null));
	Assert::same(Vote::Abstain, $voter->vote($guest, Access::Administration, null));
	Assert::same(Vote::Allow, $voter->vote($admin, Access::Administration, null));
	Assert::same(Vote::Abstain, $voter->vote($admin, Access::Administration, ArticlePrivilege::Edit));
	Assert::same(Vote::Abstain, $voter->vote($admin, Access::Administration, 'edit'));

	$voter = new ReportsVoter; // the same said by the type
	Assert::same(Vote::Allow, $voter->vote($guest, Access::Reports, null));
	Assert::same(Vote::Abstain, $voter->vote($guest, Access::Reports, 'edit'));
});


test('a returned vote is passed on', function () use ($author) {
	$voter = new LockVoter;
	Assert::same(Vote::Forbid, $voter->vote($author, new Article(locked: true), ArticlePrivilege::Edit));
	Assert::same(Vote::Abstain, $voter->vote($author, new Article(locked: true), ArticlePrivilege::View));
	Assert::same(Vote::Abstain, $voter->vote($author, new Article, ArticlePrivilege::Edit));
});


test('the trait may be used by a common ancestor, each descendant has its own types', function () use ($admin) {
	Assert::same(Vote::Allow, (new SectionVoter)->vote($admin, 'reports', null));
	Assert::same(Vote::Allow, (new SectionVoter)->vote($admin, 'reports', 'edit'));
	Assert::same(Vote::Abstain, (new SectionVoter)->vote($admin, 'reports', CommentPrivilege::Edit));
	Assert::same(Vote::Abstain, (new SectionVoter)->vote($admin, new stdClass, null));

	Assert::same(Vote::Allow, (new AdminVoter)->vote($admin, new stdClass, CommentPrivilege::Edit));
	Assert::same(Vote::Allow, (new AdminVoter)->vote($admin, new Article, ArticlePrivilege::Edit));
	Assert::same(Vote::Abstain, (new AdminVoter)->vote($admin, 'reports', ArticlePrivilege::Edit));
	Assert::same(Vote::Abstain, (new AdminVoter)->vote($admin, new stdClass, null));
});


test('works together with other voters', function () {
	$article = new Article(authorId: 1, locked: true);
	$author = new Principal(new SimpleIdentity(1), voters: [new ArticleVoter, new AccessVoter]);
	Assert::true($author->isAllowed($article, ArticlePrivilege::Edit));
	Assert::true($author->isAllowed(Access::Reports));
	Assert::false($author->isAllowed(Access::Administration));

	$author = new Principal(new SimpleIdentity(1), voters: [new ArticleVoter, new LockVoter]);
	Assert::false($author->isAllowed($article, ArticlePrivilege::Edit));
	Assert::true($author->isAllowed($article, ArticlePrivilege::View));
});


testException('missing decide()', function () use ($guest) {
	$voter = new class implements Voter {
		use TypedVoter;
	};
	$voter->vote($guest, null, null);
}, Nette\InvalidStateException::class, '%a% must have method decide(Principal $principal, <type> $resource, <type> $privilege): bool with the types it decides about.');


testException('missing type of the resource', function () use ($guest) {
	$voter = new class implements Voter {
		use TypedVoter;

		protected function decide(Principal $principal, $resource, ArticlePrivilege $privilege): bool
		{
			return true;
		}
	};
	$voter->vote($guest, null, null);
}, Nette\InvalidStateException::class);


testException('missing type of the privilege', function () use ($guest) {
	$voter = new class implements Voter {
		use TypedVoter;

		protected function decide(Principal $principal, Article $article, $privilege): bool
		{
			return true;
		}
	};
	$voter->vote($guest, null, null);
}, Nette\InvalidStateException::class);


testException('missing resource', function () use ($guest) {
	$voter = new class implements Voter {
		use TypedVoter;

		protected function decide(Principal $principal): bool
		{
			return true;
		}
	};
	$voter->vote($guest, null, null);
}, Nette\InvalidStateException::class);


testException('missing principal', function () use ($guest) {
	$voter = new class implements Voter {
		use TypedVoter;

		protected function decide(Article $article, ArticlePrivilege $privilege): bool
		{
			return true;
		}
	};
	$voter->vote($guest, null, null);
}, Nette\InvalidStateException::class);


testException('a class that does not exist', function () use ($guest) {
	$voter = new class implements Voter {
		use TypedVoter;

		protected function decide(Principal $principal, Artcle $article): bool
		{
			return true;
		}
	};
	$voter->vote($guest, null, null);
}, Nette\InvalidStateException::class, "%a%::decide() cannot decide about 'Artcle', it must be an existing class, %a%");


testException('a type that a resource never has', function () use ($guest) {
	$voter = new class implements Voter {
		use TypedVoter;

		protected function decide(Principal $principal, Article|callable $article): bool
		{
			return true;
		}
	};
	$voter->vote($guest, null, null);
}, Nette\InvalidStateException::class, "%a%::decide() cannot decide about 'callable', %a%");


abstract class PrivateVoter implements Voter
{
	use TypedVoter;

	private function decide(Principal $principal, Article $article): Vote
	{
		return Vote::Allow;
	}
}


testException('a private method', function () use ($guest) {
	$voter = new class extends PrivateVoter {
	};
	$voter->vote($guest, null, null);
}, Nette\InvalidStateException::class, 'Method PrivateVoter::decide() must not be private, PHP would call it instead of the one in a descendant.');


testException('a private method of an ancestor', function () use ($guest) {
	$voter = new class extends PrivateVoter {
		protected function decide(Principal $principal, Article $article): Vote
		{
			return Vote::Forbid;
		}
	};
	$voter->vote($guest, null, null);
}, Nette\InvalidStateException::class, 'Method PrivateVoter::decide() must not be private, %a%');
